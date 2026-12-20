//! Reserved system service `RegistryServ (ActorId = 1)` handling remote
//! `remote_actor` default-slot queries and `remote_lookup` named-export queries
//! with full protocol 4-tuple validation (SPEC §10.1, §12.3, §14.3).

use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use bytes::{Bytes, BytesMut};

use crate::codec::{DecodeCtx, EncodeCtx, RemoteProtocol, WireActorRef, WireDecode, WireEncode};
use crate::config::ConnectConfig;
use crate::error::{ActorError, ErrorCode, RequestError};
use crate::id::{
    ActorId, CodecId, ExportGeneration, InstanceNonce, NodeId, ProtocolId, ProtocolVersion,
    VariantId,
};
use crate::lockfree::CachePadded;
use crate::mailbox::Priority;
use crate::protocol::stable_protocol_id;
use crate::remote::frame::{RequestFrame, ResponseErrFrame, ResponseOkFrame, WireFrame};
use crate::remote::{AdvertisedEndpoint, RemoteTarget};
use crate::request::MessageId;
use crate::request::pending::{InternalQuotaPermit, SlotGenSlab};
use crate::runtime::ActorSystem;

/// Internal protocol ID for reserved system service `RegistryServ (ActorId = 1)`.
pub(crate) const REGISTRY_SERV_PROTOCOL_ID: ProtocolId =
    stable_protocol_id("raf.internal.registry_serv");
pub(crate) const REGISTRY_SERV_PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion::V1;
pub(crate) const REGISTRY_SERV_CODEC_ID: CodecId = CodecId::RAF_BINARY;

const VARIANT_GET_DEFAULT: VariantId = VariantId::new(1);
const VARIANT_LOOKUP_NAMED: VariantId = VariantId::new(2);

type ServiceReply = Result<Bytes, ActorError>;
type ServiceTable = Mutex<SlotGenSlab<ServiceSlot>>;
// Keep the per-system footprint at the minimum AsyncClient shard count.
const SERVICE_SHARDS: usize = crate::constants::MIN_ASYNC_CLIENT_SHARDS;
type ServiceShards = [CachePadded<ServiceTable>; SERVICE_SHARDS];

struct Registration {
    peer: NodeId,
    expected_nonce: Option<InstanceNonce>,
    expected_service: ActorId,
    permit: InternalQuotaPermit,
}

enum ServiceState {
    Waiting(Registration),
    // Claimed under the peer table lock. Only the corresponding teardown
    // may publish a result, after releasing the peer table lock.
    Disconnecting,
    Ready(ServiceReply),
}

struct ServiceSlot {
    state: ServiceState,
    waker: Option<Waker>,
}

/// Detached by the manager while it still owns the old peer incarnation.
/// Only disconnects need a table reference independent of the calling future.
pub(crate) struct PendingServiceWaiter {
    shards: Arc<ServiceShards>,
    id: MessageId,
    permit: Option<InternalQuotaPermit>,
}

impl PendingServiceWaiter {
    fn fail(&mut self, error: ActorError) {
        let waker = {
            let mut slots = self.shards[self.id.shard_index()]
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            slots.get_mut(self.id).and_then(|slot| {
                debug_assert!(matches!(slot.state, ServiceState::Disconnecting));
                slot.state = ServiceState::Ready(Err(error));
                slot.waker.take()
            })
        };
        drop(self.permit.take());
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

impl Drop for PendingServiceWaiter {
    fn drop(&mut self) {
        if self.permit.is_some() {
            self.fail(ActorError::new(ErrorCode::RemoteLinkUnreachable));
        }
    }
}

/// Cancellation owns the slot until the reply has been consumed. Neither a
/// ready reply nor a stale cancellation can address a recycled generation.
pub(crate) struct ServiceResponse<'a> {
    table: &'a ServiceTable,
    reserved: &'a AtomicUsize,
    id: MessageId,
}

impl Future for ServiceResponse<'_> {
    type Output = ServiceReply;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // RawWaker methods may execute arbitrary code, including re-entering
        // this table. Clone, drop and wake strictly outside the mutex.
        let waker = cx.waker().clone();
        let mut slots = self.table.lock().unwrap_or_else(|p| p.into_inner());
        let slot = slots.get_mut(self.id).expect("live service response slot");
        if !matches!(slot.state, ServiceState::Ready(_)) {
            let old = slot.waker.replace(waker);
            drop(slots);
            drop(old);
            return Poll::Pending;
        }
        let slot = slots.remove(self.id).expect("ready service response slot");
        drop(slots);
        self.id = MessageId::NONE;
        self.reserved.fetch_sub(1, Ordering::Release);
        let ServiceState::Ready(result) = slot.state else {
            unreachable!()
        };
        Poll::Ready(result)
    }
}

impl Drop for ServiceResponse<'_> {
    fn drop(&mut self) {
        if !self.id.is_none() {
            let removed = self
                .table
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(self.id);
            self.reserved.fetch_sub(1, Ordering::Release);
            drop(removed);
        }
    }
}

/// Isolated pending table for RegistryServ and SpawnServ. Reuse RAF's
/// generational slots with unboxed wire replies, one allocation per table
/// growth instead of one channel allocation per RPC.
pub(crate) struct SystemServiceClient {
    shards: Arc<ServiceShards>,
    reserved: CachePadded<AtomicUsize>,
}

impl SystemServiceClient {
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn new() -> Self {
        Self::with_nonce(InstanceNonce::new(1))
    }

    /// Creates a service client whose per-shard generational slabs are seeded
    /// from `local_nonce` so restarted incarnations of the same `NodeId` start
    /// from disjoint `MessageId` / `SpawnId` spaces (`R08`).
    pub(crate) fn with_nonce(local_nonce: InstanceNonce) -> Self {
        // SplitMix64 avalanche fold to a non-zero 32-bit initial generation.
        let mut z = local_nonce.as_u64().wrapping_add(0x9E37_79B9_7F4A_7C15);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        let base_gen = ((z as u32) ^ ((z >> 32) as u32)).max(1);
        Self {
            shards: Arc::new(std::array::from_fn(|idx| {
                let shard_gen = base_gen
                    .wrapping_add((idx as u32).wrapping_mul(0x0101_0101))
                    .max(1);
                CachePadded::new(Mutex::new(SlotGenSlab::with_initial_gen(
                    idx as u8, shard_gen,
                )))
            })),
            reserved: CachePadded::new(AtomicUsize::new(0)),
        }
    }

    pub(crate) fn register_waiter(
        &self,
        sys: &ActorSystem,
        peer: NodeId,
        expected_nonce: Option<InstanceNonce>,
        expected_service: ActorId,
    ) -> Result<(MessageId, ServiceResponse<'_>), ActorError> {
        let permit = sys
            .pending_quota()
            .try_acquire_internal_permit()
            .map_err(|_| {
                ActorError::with_message(
                    ErrorCode::TooManyPendingRequests,
                    "system internal pending-request quota exhausted",
                )
            })?;
        let max_service_pending = sys.config().max_system_pending_requests.max(1);
        let idx = crate::request::pending::local_shard_index(SERVICE_SHARDS - 1);
        let table = &self.shards[idx];
        let mut slots = table.lock().unwrap_or_else(|p| p.into_inner());
        // Pair with fail_all's scan so shutdown cannot strand a late registration.
        if sys.is_shutting_down() {
            return Err(ActorError::new(ErrorCode::ActorSystemShutdown));
        }
        // Bound retained, unconsumed replies across all shards, independently
        // of the shared internal quota released on completion.
        if self.reserved.fetch_add(1, Ordering::AcqRel) >= max_service_pending {
            self.reserved.fetch_sub(1, Ordering::Release);
            return Err(ActorError::with_message(
                ErrorCode::TooManyPendingRequests,
                format!(
                    "system service client exceeded max_system_pending_requests ({max_service_pending})"
                ),
            ));
        }
        let id = slots.insert(ServiceSlot {
            state: ServiceState::Waiting(Registration {
                peer,
                expected_nonce,
                expected_service,
                permit,
            }),
            waker: None,
        });
        drop(slots);
        let id = id.map_err(|_| {
            self.reserved.fetch_sub(1, Ordering::Release);
            ActorError::new(ErrorCode::TooManyPendingRequests)
        })?;
        Ok((
            id,
            ServiceResponse {
                table,
                reserved: &self.reserved,
                id,
            },
        ))
    }

    fn complete(
        &self,
        peer: NodeId,
        peer_nonce: Option<InstanceNonce>,
        dest_actor: ActorId,
        msg_id: MessageId,
        result: ServiceReply,
    ) {
        let (registration, waker) = {
            let Some(table) = self.shards.get(msg_id.shard_index()) else {
                return;
            };
            let mut slots = table.lock().unwrap_or_else(|p| p.into_inner());
            let Some(slot) = slots.get_mut(msg_id) else {
                return;
            };
            let ServiceState::Waiting(r) = &slot.state else {
                return;
            };
            if r.peer != peer
                || r.expected_service != dest_actor
                || r.expected_nonce.is_some_and(|exp| peer_nonce != Some(exp))
            {
                return;
            }
            let old = std::mem::replace(&mut slot.state, ServiceState::Ready(result));
            (old, slot.waker.take())
        };
        drop(registration);
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    pub(crate) fn complete_ok(
        &self,
        peer: NodeId,
        peer_nonce: Option<InstanceNonce>,
        dest_actor: ActorId,
        msg_id: MessageId,
        payload: Bytes,
    ) {
        self.complete(peer, peer_nonce, dest_actor, msg_id, Ok(payload));
    }

    pub(crate) fn complete_err(
        &self,
        peer: NodeId,
        peer_nonce: Option<InstanceNonce>,
        dest_actor: ActorId,
        msg_id: MessageId,
        error: RequestError,
    ) {
        let actor_err = match error {
            RequestError::Failed(e) => e,
            RequestError::Timeout => ActorError::new(ErrorCode::RequestTimeout),
            RequestError::ReceiverDown => ActorError::new(ErrorCode::RequestReceiverDown),
            RequestError::BrokenPromise => ActorError::new(ErrorCode::BrokenPromise),
            RequestError::MailboxFull => ActorError::new(ErrorCode::MailboxFull),
            RequestError::TooManyPendingRequests => {
                ActorError::new(ErrorCode::TooManyPendingRequests)
            }
            RequestError::SystemShutdown => ActorError::new(ErrorCode::ActorSystemShutdown),
            RequestError::RemoteLinkUnreachable => {
                ActorError::new(ErrorCode::RemoteLinkUnreachable)
            }
            RequestError::WriteQueueFull => ActorError::new(ErrorCode::WriteQueueFull),
            RequestError::NoRouteToReceivingNode => {
                ActorError::new(ErrorCode::NoRouteToReceivingNode)
            }
            RequestError::ActorUnpublished => ActorError::new(ErrorCode::ActorUnpublished),
        };
        self.complete(peer, peer_nonce, dest_actor, msg_id, Err(actor_err));
    }

    fn detach(&self, matches: impl Fn(&Registration) -> bool) -> Vec<PendingServiceWaiter> {
        let mut detached = Vec::new();
        for table in self.shards.iter() {
            let mut slots = table.lock().unwrap_or_else(|p| p.into_inner());
            for (id, slot) in slots.iter_mut() {
                if !matches!(&slot.state, ServiceState::Waiting(r) if matches(r)) {
                    continue;
                }
                let ServiceState::Waiting(r) =
                    std::mem::replace(&mut slot.state, ServiceState::Disconnecting)
                else {
                    unreachable!()
                };
                detached.push(PendingServiceWaiter {
                    shards: Arc::clone(&self.shards),
                    id,
                    permit: Some(r.permit),
                });
            }
        }
        detached
    }

    pub(crate) fn take_all_for_peer_incarnation(
        &self,
        peer: NodeId,
        old_nonce: Option<InstanceNonce>,
    ) -> Vec<PendingServiceWaiter> {
        self.detach(|r| {
            r.peer == peer && old_nonce.is_none_or(|n| r.expected_nonce.is_none_or(|en| en == n))
        })
    }

    pub(crate) fn dispatch_failed_waiters(waiters: Vec<PendingServiceWaiter>, error: ActorError) {
        for mut w in waiters {
            w.fail(error.clone());
        }
    }

    pub(crate) fn fail_all(&self, error: ActorError) {
        Self::dispatch_failed_waiters(self.detach(|_| true), error);
    }
}

/// Built-in reserved system service `RegistryServ (ActorId = 1)`.
pub(crate) struct RegistryServ;

impl RegistryServ {
    /// Handles an inbound `WireFrame::Request` targeting `ActorId::REGISTRY_SERV`.
    pub(crate) fn handle_inbound_request(
        sys: &ActorSystem,
        peer: NodeId,
        peer_nonce: Option<InstanceNonce>,
        req: RequestFrame,
    ) {
        let response_frame = match Self::execute_request(sys, &req) {
            Ok(payload) => WireFrame::ResponseOk(ResponseOkFrame {
                source_actor: Some(ActorId::REGISTRY_SERV),
                dest_actor: req.source_actor.unwrap_or(ActorId::REGISTRY_SERV),
                message_id: req.message_id,
                priority: req.priority,
                payload,
            }),
            Err(error) => WireFrame::ResponseErr(ResponseErrFrame {
                source_actor: Some(ActorId::REGISTRY_SERV),
                dest_actor: req.source_actor.unwrap_or(ActorId::REGISTRY_SERV),
                message_id: req.message_id,
                priority: req.priority,
                error: RequestError::Failed(error),
            }),
        };

        let _ = sys.remote_manager().send_control_frame_or_routed(
            sys,
            peer,
            peer_nonce,
            &response_frame,
        );
    }

    fn execute_request(sys: &ActorSystem, req: &RequestFrame) -> Result<Bytes, ActorError> {
        if sys.is_shutting_down() {
            return Err(ActorError::new(ErrorCode::ActorSystemShutdown));
        }
        if req.protocol_id != REGISTRY_SERV_PROTOCOL_ID
            || req.protocol_version != REGISTRY_SERV_PROTOCOL_VERSION
            || req.codec_id != REGISTRY_SERV_CODEC_ID
        {
            return Err(ActorError::with_message(
                ErrorCode::ProtocolMismatch,
                "invalid RegistryServ protocol metadata",
            ));
        }

        let mut src: &[u8] = &req.payload;
        let mut dec = DecodeCtx::new(sys);
        let export_table = sys.remote_manager().export_table();

        let resolved = match req.variant_id {
            VARIANT_GET_DEFAULT => {
                let endpoint = AdvertisedEndpoint::wire_decode(&mut src, &mut dec)?;
                let proto_id = ProtocolId::new(u64::wire_decode(&mut src, &mut dec)?);
                let proto_ver = ProtocolVersion::new(u32::wire_decode(&mut src, &mut dec)?);
                let codec_id = CodecId::new(u16::wire_decode(&mut src, &mut dec)?);
                if !src.is_empty() {
                    return Err(ActorError::new(ErrorCode::SerializationFailed));
                }
                export_table.lookup_default(endpoint, proto_id, proto_ver, codec_id)?
            }
            VARIANT_LOOKUP_NAMED => {
                let endpoint = Option::<AdvertisedEndpoint>::wire_decode(&mut src, &mut dec)?;
                let name = String::wire_decode(&mut src, &mut dec)?;
                let proto_id = ProtocolId::new(u64::wire_decode(&mut src, &mut dec)?);
                let proto_ver = ProtocolVersion::new(u32::wire_decode(&mut src, &mut dec)?);
                let codec_id = CodecId::new(u16::wire_decode(&mut src, &mut dec)?);
                if !src.is_empty() {
                    return Err(ActorError::new(ErrorCode::SerializationFailed));
                }
                export_table.lookup_named(endpoint, &name, proto_id, proto_ver, codec_id)?
            }
            other => {
                return Err(ActorError::with_message(
                    ErrorCode::ProtocolMismatch,
                    format!("unknown RegistryServ variant {other}"),
                ));
            }
        };

        let mut out = BytesMut::with_capacity(resolved.wire.encoded_len());
        resolved.wire.encode_wire(&mut out);
        Ok(out.freeze())
    }

    /// Queries the default published actor at `config` (`remote_actor`).
    pub(crate) async fn query_default<P: RemoteProtocol>(
        sys: &ActorSystem,
        config: ConnectConfig,
    ) -> Result<WireActorRef, ActorError> {
        if sys.is_shutting_down() {
            return Err(ActorError::new(ErrorCode::ActorSystemShutdown));
        }
        let overall = config
            .overall_timeout
            .unwrap_or(sys.config().remote_lookup_timeout);
        let target_label = config.target.to_string();

        tokio::time::timeout(overall, async {
            let (peer_node_id, endpoint) =
                sys.remote_manager().connect_resolved(sys, &config).await?;
            if peer_node_id == sys.node_id() {
                let resolved = sys.remote_manager().export_table().lookup_default(
                    endpoint,
                    P::PROTOCOL_ID,
                    P::PROTOCOL_VERSION,
                    P::CODEC_ID,
                )?;
                return Ok(resolved.wire);
            }

            let mut payload = BytesMut::with_capacity(endpoint.wire_size_hint() + 14);
            let mut enc = EncodeCtx::new(sys);
            endpoint.wire_encode(&mut payload, &mut enc)?;
            P::PROTOCOL_ID
                .as_u64()
                .wire_encode(&mut payload, &mut enc)?;
            P::PROTOCOL_VERSION
                .as_u32()
                .wire_encode(&mut payload, &mut enc)?;
            P::CODEC_ID.as_u16().wire_encode(&mut payload, &mut enc)?;

            Self::send_registry_rpc(sys, peer_node_id, VARIANT_GET_DEFAULT, payload.freeze()).await
        })
        .await
        .map_err(|_| {
            ActorError::with_message(
                ErrorCode::ConnectionTimeout,
                format!("remote_actor({target_label}) timed out after {overall:?}"),
            )
        })?
    }

    /// Queries a named exported actor on `target` (`remote_lookup`), supporting
    /// `ConnectConfig`, `AdvertisedEndpoint`, `SocketAddr`, or already-connected
    /// `NodeId` (Q77).
    pub(crate) async fn query_named<P: RemoteProtocol>(
        sys: &ActorSystem,
        target: RemoteTarget,
        name: &str,
    ) -> Result<WireActorRef, ActorError> {
        if sys.is_shutting_down() {
            return Err(ActorError::new(ErrorCode::ActorSystemShutdown));
        }
        let overall = match &target {
            RemoteTarget::Connect(cfg) => cfg
                .overall_timeout
                .unwrap_or(sys.config().remote_lookup_timeout),
            _ => sys.config().remote_lookup_timeout,
        };

        tokio::time::timeout(overall, async {
            let (peer_node_id, bound_endpoint) = match target {
                RemoteTarget::Node(nid) => (nid, None),
                RemoteTarget::Connect(cfg) => {
                    let (nid, ep) = sys.remote_manager().connect_resolved(sys, &cfg).await?;
                    (nid, Some(ep))
                }
                RemoteTarget::Advertised(ep) => {
                    let nid = sys.remote_manager().connect_to_advertised(sys, ep).await?;
                    (nid, Some(ep))
                }
                RemoteTarget::Host {
                    host,
                    port,
                    transport,
                } => {
                    let (nid, ep) = sys
                        .remote_manager()
                        .connect_to_host(sys, host, port, transport)
                        .await?;
                    (nid, Some(ep))
                }
            };

            if peer_node_id == sys.node_id() {
                let resolved = sys.remote_manager().export_table().lookup_named(
                    bound_endpoint,
                    name,
                    P::PROTOCOL_ID,
                    P::PROTOCOL_VERSION,
                    P::CODEC_ID,
                )?;
                return Ok(resolved.wire);
            }

            let mut payload =
                BytesMut::with_capacity(bound_endpoint.wire_size_hint() + 4 + name.len() + 14);
            let mut enc = EncodeCtx::new(sys);
            bound_endpoint.wire_encode(&mut payload, &mut enc)?;
            // Encode `&str` directly without allocating a temporary `String` (`P6`).
            enc.consume_collection_elements(name.len())?;
            let str_bytes = 4usize.saturating_add(name.len());
            enc.check_additional_budget(&payload, str_bytes)?;
            crate::codec::wire_buf::put_u32_le(&mut payload, name.len() as u32);
            crate::codec::wire_buf::put_bytes(&mut payload, name.as_bytes());
            P::PROTOCOL_ID
                .as_u64()
                .wire_encode(&mut payload, &mut enc)?;
            P::PROTOCOL_VERSION
                .as_u32()
                .wire_encode(&mut payload, &mut enc)?;
            P::CODEC_ID.as_u16().wire_encode(&mut payload, &mut enc)?;

            Self::send_registry_rpc(sys, peer_node_id, VARIANT_LOOKUP_NAMED, payload.freeze()).await
        })
        .await
        .map_err(|_| {
            ActorError::with_message(
                ErrorCode::ConnectionTimeout,
                format!("remote_lookup(`{name}`) timed out after {overall:?}"),
            )
        })?
    }

    async fn send_registry_rpc(
        sys: &ActorSystem,
        peer: NodeId,
        variant_id: VariantId,
        payload: Bytes,
    ) -> Result<WireActorRef, ActorError> {
        let mgr = sys.remote_manager();
        let direct_conn = mgr.get_connection(peer);
        let peer_nonce = if let Some(ref conn) = direct_conn {
            Some(conn.peer_nonce())
        } else if sys.config().allow_indirect_routing
            && mgr.get_routed_next_hop_connection(sys, peer).is_some()
        {
            None
        } else {
            return Err(ActorError::with_message(
                ErrorCode::NoRouteToReceivingNode,
                format!("no active connection or static route to peer node {peer}"),
            ));
        };

        let (msg_id, rx) = mgr.system_service_client().register_waiter(
            sys,
            peer,
            peer_nonce,
            ActorId::REGISTRY_SERV,
        )?;
        let req_frame = WireFrame::Request(RequestFrame {
            source_actor: Some(ActorId::REGISTRY_SERV),
            dest_actor: ActorId::REGISTRY_SERV,
            export_gen: ExportGeneration::INITIAL,
            protocol_id: REGISTRY_SERV_PROTOCOL_ID,
            protocol_version: REGISTRY_SERV_PROTOCOL_VERSION,
            codec_id: REGISTRY_SERV_CODEC_ID,
            variant_id,
            message_id: msg_id,
            priority: Priority::High,
            payload,
        });

        let send_res = if let Some(ref conn) = direct_conn {
            match conn.send_control_frame(&req_frame) {
                Ok(()) => Ok(()),
                Err(_) if conn.is_writes_retired() => mgr.send_control_frame_to_peer_nonce(
                    peer,
                    peer_nonce.expect("direct nonce present"),
                    &req_frame,
                ),
                Err(err) => Err(err),
            }
        } else {
            mgr.send_control_frame_or_routed(sys, peer, None, &req_frame)
        };
        if let Err(err) = send_res {
            let code = if err == crate::error::SendError::NoRouteToReceivingNode {
                ErrorCode::NoRouteToReceivingNode
            } else {
                ErrorCode::RemoteLinkUnreachable
            };
            return Err(ActorError::with_message(
                code,
                format!("failed to send RegistryServ request to {peer}: {err}"),
            ));
        }

        let reply_bytes = rx.await?;
        let mut rd: &[u8] = &reply_bytes;
        let wire = WireActorRef::decode_wire(&mut rd)?;
        if !rd.is_empty() {
            return Err(ActorError::new(ErrorCode::SerializationFailed));
        }
        if wire.addr.node_id != peer {
            return Err(ActorError::with_message(
                ErrorCode::ProtocolMismatch,
                format!(
                    "RegistryServ on {peer} returned spoofed actor address {} belonging to another node",
                    wire.addr
                ),
            ));
        }
        Ok(wire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn service_response_is_generation_bound_and_cancel_safe() {
        let sys = ActorSystem::new(Default::default()).unwrap();
        let client = SystemServiceClient::new();
        let peer = NodeId::new(2);
        let nonce = Some(InstanceNonce::new(3));
        let service = ActorId::REGISTRY_SERV;
        let register = || client.register_waiter(&sys, peer, nonce, service).unwrap();
        let (stale, cancelled) = register();
        drop(cancelled);
        assert_eq!(sys.pending_quota().active_internal(), 0);

        let (id, mut rx) = register();
        assert_ne!(stale, id);
        assert_eq!(stale.slot_index(), id.slot_index());
        let wrong = Bytes::from_static(b"wrong");
        client.complete_ok(peer, nonce, service, stale, wrong.clone());
        client.complete_ok(NodeId::new(4), nonce, service, id, wrong.clone());
        client.complete_ok(peer, None, service, id, wrong.clone());
        client.complete_ok(peer, nonce, ActorId::SPAWN_SERV, id, wrong);
        assert_eq!(sys.pending_quota().active_internal(), 1);
        std::future::poll_fn(|cx| {
            assert!(Pin::new(&mut rx).poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        client.complete_ok(peer, nonce, service, id, Bytes::from_static(b"right"));
        client.complete_err(peer, nonce, service, id, RequestError::Timeout);
        assert_eq!(sys.pending_quota().active_internal(), 0);
        assert_eq!(rx.await.unwrap(), "right");

        let (_, aborted) = register();
        let snapshot = client.take_all_for_peer_incarnation(peer, nonce);
        drop(aborted);
        let (live_id, live) = register();
        SystemServiceClient::dispatch_failed_waiters(
            snapshot,
            ActorError::new(ErrorCode::RemoteLinkUnreachable),
        );
        assert_eq!(sys.pending_quota().active_internal(), 1);
        client.complete_err(peer, nonce, service, live_id, RequestError::Timeout);
        assert_eq!(live.await.unwrap_err().code, ErrorCode::RequestTimeout);
        assert_eq!(sys.pending_quota().active_internal(), 0);
        sys.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn service_slot_capacity_spans_threads_and_tracks_unconsumed_replies() {
        const LIMIT: usize = 8;
        let sys = ActorSystem::new(crate::config::ActorSystemConfig {
            max_system_pending_requests: LIMIT,
            ..Default::default()
        })
        .unwrap();
        let client = SystemServiceClient::new();
        let peer = NodeId::new(2);
        let service = ActorId::REGISTRY_SERV;
        let register = || client.register_waiter(&sys, peer, None, service);
        let pending: Vec<_> = std::thread::scope(|scope| {
            let workers: Vec<_> = (0..LIMIT).map(|_| scope.spawn(register)).collect();
            workers
                .into_iter()
                .map(|worker| worker.join().unwrap().unwrap())
                .collect()
        });
        assert_eq!(sys.pending_quota().active_internal(), LIMIT);
        assert_eq!(
            register().err().unwrap().code,
            ErrorCode::TooManyPendingRequests
        );
        for (id, _) in &pending {
            client.complete_ok(peer, None, service, *id, Bytes::new());
        }
        assert_eq!(sys.pending_quota().active_internal(), 0);
        assert_eq!(
            register().err().unwrap().code,
            ErrorCode::TooManyPendingRequests
        );
        drop(pending);
        let (id, rx) = register().unwrap();
        client.complete_ok(peer, None, service, id, Bytes::new());
        rx.await.unwrap();
        assert_eq!(client.reserved.load(Ordering::Acquire), 0);
        sys.shutdown().await.unwrap();
        assert_eq!(
            register().err().unwrap().code,
            ErrorCode::ActorSystemShutdown
        );
        assert_eq!(sys.pending_quota().active_internal(), 0);
    }

    #[tokio::test]
    async fn service_disconnect_claims_only_the_old_incarnation_and_wakes_the_waiter() {
        let sys = ActorSystem::new(Default::default()).unwrap();
        let client = SystemServiceClient::new();
        let peer = NodeId::new(2);
        let service = ActorId::SPAWN_SERV;
        let old = Some(InstanceNonce::new(3));
        let (id, rx) = client.register_waiter(&sys, peer, old, service).unwrap();
        let (_, next) = client
            .register_waiter(&sys, peer, Some(InstanceNonce::new(4)), service)
            .unwrap();
        let snapshot = client.take_all_for_peer_incarnation(peer, old);
        assert_eq!(snapshot.len(), 1);
        client.complete_ok(peer, old, service, id, Bytes::new());
        let finish = async {
            SystemServiceClient::dispatch_failed_waiters(
                snapshot,
                ActorError::new(ErrorCode::NoRouteToReceivingNode),
            );
        };
        let (answer, ()) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            tokio::join!(biased; rx, finish)
        })
        .await
        .unwrap();
        assert_eq!(answer.unwrap_err().code, ErrorCode::NoRouteToReceivingNode);
        assert_eq!(sys.pending_quota().active_internal(), 1);
        client.fail_all(ActorError::new(ErrorCode::ActorSystemShutdown));
        assert_eq!(next.await.unwrap_err().code, ErrorCode::ActorSystemShutdown);
        assert_eq!(sys.pending_quota().active_internal(), 0);
        assert_eq!(client.reserved.load(Ordering::Acquire), 0);
        assert!(client.shards.iter().all(|t| t.lock().unwrap().len() == 0));
        sys.shutdown().await.unwrap();
    }
}
