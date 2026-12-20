//! Strong-referenced single-namespace local name table (`NameTable`).
//!
//! Implements SPEC §10.1 (Q64 & Q78):
//! - Single namespace per node: `name -> (strong ActorRef<P>, exported flag)`.
//! - `register(name, actor)` creates a local private entry (`exported = false`).
//! - `publish_named` (S22) inserts an exported entry (`exported = true`) in the
//!   same namespace.
//! - Name conflict rule: if `name` is occupied by a *different* actor, returns
//!   `Err(ErrorCode::AlreadyRegistered)`.
//! - Aliases allowed: the same actor may hold multiple names; when the actor
//!   terminates, ALL aliases are removed automatically via `attach_on_terminate`.
//! - Isolation guard (Q78): `unregister(name)` ONLY removes `exported == false`
//!   entries and rejects `exported == true` entries with an error directing the
//!   caller to `unpublish_named`.

use std::any::Any;
use std::collections::HashMap;
use std::sync::{Arc, RwLock, Weak};

use crate::actor::ActorRef;
use crate::actor::handle::TerminateAttachment;
use crate::error::{ActorError, ErrorCode};
use crate::id::{ActorAddr, ProtocolId};
use crate::protocol::Protocol;

struct NameEntry {
    addr: ActorAddr,
    protocol_id: ProtocolId,
    /// Type-erased strong `ActorRef<P>` keeping the registered actor alive.
    strong_ref: Box<dyn Any + Send + Sync>,
    /// `false` for local `register`, `true` for remote `publish_named`.
    exported: bool,
}

struct HookSlot {
    gen_id: u64,
    attachment: Option<TerminateAttachment>,
}

struct NameTableState {
    closed: bool,
    entries: HashMap<Arc<str>, NameEntry>,
    /// Reverse index mapping each registered actor address to all its aliases
    /// for O(k) cleanup on termination (sharing a single `Arc<str>` with `entries`).
    by_addr: HashMap<ActorAddr, Vec<Arc<str>>>,
    /// Active revocable `on_terminate` attachment per registered actor address;
    /// detached immediately when the actor's last alias is unregistered.
    hooks: HashMap<ActorAddr, HookSlot>,
    next_hook_gen: u64,
}

/// Deferred `NameTable` drop/detach payload so callers holding an outer lock
/// (such as `ExportTable::state`) always detach termination hooks and drop
/// strong `ActorRef<P>` handles strictly OUTSIDE every lock (`R5`).
#[must_use]
pub(crate) struct NameTableCleanup {
    dropped: Option<Box<dyn Any + Send + Sync>>,
    detached: Option<TerminateAttachment>,
}

impl NameTableCleanup {
    #[inline]
    pub(crate) fn run(self) {
        if let Some(att) = self.detached {
            att.detach();
        }
        drop(self.dropped);
    }
}

/// Deferred termination-hook installation token returned by
/// [`NameTable::insert_entry_deferred`] so `ExportTable::publish_named` can
/// release `ExportTable::state` BEFORE calling `attach_on_terminate_handle` (`R5`).
#[must_use]
pub(crate) struct PendingNameHook {
    hook_gen: Option<u64>,
    name: Arc<str>,
}

impl PendingNameHook {
    pub(crate) fn finish<P: Protocol>(
        self,
        table: &NameTable,
        actor: &ActorRef<P>,
    ) -> Result<(), ActorError> {
        let addr = actor.addr();
        let Some(expected_gen) = self.hook_gen else {
            // Even when an earlier alias already installed the termination hook,
            // verify the actor did not enter `on_exit` (`CLOSED_BIT`) concurrently.
            if actor.downgrade().upgrade().is_none() {
                if let Some(cleanup) = table.remove_if_addr_deferred(&self.name, addr) {
                    cleanup.run();
                }
                return Err(ActorError::with_message(
                    ErrorCode::UnknownActor,
                    format!(
                        "actor {addr} terminated while registering name `{}`",
                        self.name
                    ),
                ));
            }
            return Ok(());
        };
        let weak_state: Weak<RwLock<NameTableState>> = Arc::downgrade(&table.state);
        let fired_synchronously = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let fired_cb = Arc::clone(&fired_synchronously);
        let att = actor.attach_on_terminate_handle(move |_| {
            fired_cb.store(true, std::sync::atomic::Ordering::Release);
            if let Some(state_arc) = weak_state.upgrade() {
                let dropped = remove_all_for_addr(&state_arc, addr);
                // Drop strong ActorRefs strictly outside the lock!
                drop(dropped);
            }
        });
        if att.is_none() || fired_synchronously.load(std::sync::atomic::Ordering::Acquire) {
            if let Some(cleanup) = table.remove_if_addr_deferred(&self.name, addr) {
                cleanup.run();
            }
            return Err(ActorError::with_message(
                ErrorCode::UnknownActor,
                format!(
                    "actor {addr} terminated while registering name `{}`",
                    self.name
                ),
            ));
        }
        // Actor may have entered `on_exit` (`CLOSED_BIT` set) while `terminated_reason`
        // is still `None`: roll back immediately instead of keeping a dead actor registered.
        if actor.downgrade().upgrade().is_none() {
            att.detach();
            if let Some(cleanup) = table.remove_if_addr_deferred(&self.name, addr) {
                cleanup.run();
            }
            return Err(ActorError::with_message(
                ErrorCode::UnknownActor,
                format!(
                    "actor {addr} terminated while registering name `{}`",
                    self.name
                ),
            ));
        }
        let orphan_att = {
            let mut state = table.state.write().unwrap_or_else(|p| p.into_inner());
            if !state.closed
                && state.by_addr.contains_key(&addr)
                && let Some(slot) = state.hooks.get_mut(&addr)
                && slot.gen_id == expected_gen
            {
                slot.attachment = Some(att);
                None
            } else {
                Some(att)
            }
        };
        if let Some(orphan) = orphan_att {
            orphan.detach();
        }
        Ok(())
    }
}

/// Strong-referenced single-namespace name registry shared across an [`crate::ActorSystem`].
pub(crate) struct NameTable {
    state: Arc<RwLock<NameTableState>>,
}

impl NameTable {
    pub(crate) fn new() -> Self {
        Self {
            state: Arc::new(RwLock::new(NameTableState {
                closed: false,
                entries: HashMap::new(),
                by_addr: HashMap::new(),
                hooks: HashMap::new(),
                next_hook_gen: 0,
            })),
        }
    }

    /// Registers a local private name (`exported = false`) for `actor`.
    pub(crate) fn register<P: Protocol>(
        &self,
        name: String,
        actor: ActorRef<P>,
    ) -> Result<(), ActorError> {
        self.insert_entry(name, actor, false)
    }

    /// Inserts a name entry (either local `exported = false` or remote `exported = true`).
    ///
    /// Shared by `register` (S17) and `publish_named` (S22) to guarantee strict
    /// single-namespace conflict checking.
    pub(crate) fn insert_entry<P: Protocol>(
        &self,
        name: String,
        actor: ActorRef<P>,
        exported: bool,
    ) -> Result<(), ActorError> {
        let pending = self.insert_entry_deferred(name, actor.clone(), exported)?;
        pending.finish(self, &actor)
    }

    /// Inserts the entry under `self.state` without calling
    /// `attach_on_terminate_handle`, returning a [`PendingNameHook`] that the
    /// caller MUST finalize via [`PendingNameHook::finish`] strictly outside
    /// any outer lock (`ExportTable::state`, `R5`).
    pub(crate) fn insert_entry_deferred<P: Protocol>(
        &self,
        name: String,
        actor: ActorRef<P>,
        exported: bool,
    ) -> Result<PendingNameHook, ActorError> {
        let addr = actor.addr();
        let key: Arc<str> = Arc::from(name);
        let mut state = self.state.write().unwrap_or_else(|p| p.into_inner());
        if state.closed {
            return Err(ActorError::new(ErrorCode::ActorSystemShutdown));
        }
        if actor.downgrade().upgrade().is_none() {
            return Err(ActorError::with_message(
                ErrorCode::UnknownActor,
                format!("cannot register name `{key}` for already-terminated actor {addr}"),
            ));
        }
        if let Some(existing) = state.entries.get(key.as_ref()) {
            if existing.addr != addr {
                return Err(ActorError::with_message(
                    ErrorCode::AlreadyRegistered,
                    format!(
                        "name `{key}` is already registered to actor {}",
                        existing.addr
                    ),
                ));
            }
            // Same actor re-registering the same name:
            // - Local register on an already-exported name keeps `exported = true` (no downgrade).
            // - Remote publish_named on an existing local name upgrades to `exported = true`
            //   or reports AlreadyPublished if already exported.
            if exported && existing.exported {
                return Err(ActorError::with_message(
                    ErrorCode::AlreadyPublished,
                    format!("name `{key}` is already published"),
                ));
            }
            if exported && let Some(entry) = state.entries.get_mut(key.as_ref()) {
                entry.exported = true;
            }
            return Ok(PendingNameHook {
                hook_gen: None,
                name: key,
            });
        }

        let install_gen = if !state.hooks.contains_key(&addr) {
            state.next_hook_gen = state.next_hook_gen.wrapping_add(1).max(1);
            let gen_id = state.next_hook_gen;
            state.hooks.insert(
                addr,
                HookSlot {
                    gen_id,
                    attachment: None,
                },
            );
            Some(gen_id)
        } else {
            None
        };
        state.entries.insert(
            Arc::clone(&key),
            NameEntry {
                addr,
                protocol_id: P::PROTOCOL_ID,
                strong_ref: Box::new(actor),
                exported,
            },
        );
        state
            .by_addr
            .entry(addr)
            .or_default()
            .push(Arc::clone(&key));
        Ok(PendingNameHook {
            hook_gen: install_gen,
            name: key,
        })
    }

    /// Removes a local private (`exported == false`) name from the table.
    ///
    /// Rejects `exported == true` entries to prevent accidental unpublishing
    /// of remote services (SPEC §10.1 / Q78).
    pub(crate) fn unregister(&self, name: &str) -> Result<(), ActorError> {
        let cleanup = {
            let mut state = self.state.write().unwrap_or_else(|p| p.into_inner());
            let Some(entry) = state.entries.get(name) else {
                return Err(ActorError::with_message(
                    ErrorCode::UnknownActor,
                    format!("no local actor registered under name `{name}`"),
                ));
            };
            if entry.exported {
                return Err(ActorError::with_message(
                    ErrorCode::AlreadyPublished,
                    format!(
                        "name `{name}` is remotely exported; use `unpublish_named` instead of `unregister`"
                    ),
                ));
            }
            let removed = state.entries.remove(name).expect("entry verified present");
            let det = remove_alias_from_index(&mut state, removed.addr, name);
            NameTableCleanup {
                dropped: Some(removed.strong_ref),
                detached: det,
            }
        };
        // CRITICAL: Detach hook and drop strong `ActorRef<P>` strictly outside the lock
        // to prevent re-entrancy deadlock if dropping triggers `Unreachable` -> `on_terminate`.
        cleanup.run();
        Ok(())
    }

    /// Removes a remotely exported (`exported == true`) name, deferring hook
    /// detachment and strong-ref drop to the returned [`NameTableCleanup`] (`R5`).
    #[allow(dead_code)]
    pub(crate) fn remove_exported_deferred(
        &self,
        name: &str,
    ) -> Result<(ActorAddr, NameTableCleanup), ActorError> {
        let mut state = self.state.write().unwrap_or_else(|p| p.into_inner());
        let Some(entry) = state.entries.get(name) else {
            return Err(ActorError::with_message(
                ErrorCode::ActorNotExported,
                format!("no remotely exported actor under name `{name}`"),
            ));
        };
        if !entry.exported {
            return Err(ActorError::with_message(
                ErrorCode::ActorNotExported,
                format!("name `{name}` is locally registered but not remotely exported"),
            ));
        }
        let removed = state.entries.remove(name).expect("entry verified present");
        let det = remove_alias_from_index(&mut state, removed.addr, name);
        Ok((
            removed.addr,
            NameTableCleanup {
                dropped: Some(removed.strong_ref),
                detached: det,
            },
        ))
    }

    /// Removes a remotely exported (`exported == true`) name (used by S22 `unpublish_named`).
    #[allow(dead_code)]
    pub(crate) fn remove_exported(&self, name: &str) -> Result<ActorAddr, ActorError> {
        let (addr, cleanup) = self.remove_exported_deferred(name)?;
        cleanup.run();
        Ok(addr)
    }

    /// Removes a remotely exported (`exported == true`) name ONLY if it is
    /// still bound to `expected_addr`, deferring hook detach and strong-ref drop (`R5`).
    #[allow(dead_code)]
    pub(crate) fn remove_exported_if_addr_deferred(
        &self,
        name: &str,
        expected_addr: ActorAddr,
    ) -> Option<NameTableCleanup> {
        let mut state = self.state.write().unwrap_or_else(|p| p.into_inner());
        let matches = state
            .entries
            .get(name)
            .is_some_and(|e| e.exported && e.addr == expected_addr);
        if !matches {
            return None;
        }
        let removed = state.entries.remove(name).expect("entry verified present");
        let det = remove_alias_from_index(&mut state, removed.addr, name);
        Some(NameTableCleanup {
            dropped: Some(removed.strong_ref),
            detached: det,
        })
    }

    /// Removes any entry (local or exported) bound to `expected_addr` (used for
    /// immediate rollback when an actor enters `on_exit` mid-registration).
    fn remove_if_addr_deferred(
        &self,
        name: &str,
        expected_addr: ActorAddr,
    ) -> Option<NameTableCleanup> {
        let mut state = self.state.write().unwrap_or_else(|p| p.into_inner());
        let matches = state
            .entries
            .get(name)
            .is_some_and(|e| e.addr == expected_addr);
        if !matches {
            return None;
        }
        let removed = state.entries.remove(name).expect("entry verified present");
        let det = remove_alias_from_index(&mut state, removed.addr, name);
        Some(NameTableCleanup {
            dropped: Some(removed.strong_ref),
            detached: det,
        })
    }

    /// Removes a remotely exported (`exported == true`) name ONLY if it is
    /// still bound to `expected_addr`, preventing a dying actor's termination
    /// cleanup from deleting a concurrently re-published actor's binding.
    #[allow(dead_code)]
    pub(crate) fn remove_exported_if_addr(&self, name: &str, expected_addr: ActorAddr) -> bool {
        if let Some(cleanup) = self.remove_exported_if_addr_deferred(name, expected_addr) {
            cleanup.run();
            true
        } else {
            false
        }
    }

    /// Looks up a named actor (sees BOTH local and exported entries) and
    /// verifies `P::PROTOCOL_ID`.
    pub(crate) fn lookup<P: Protocol>(
        &self,
        name: &str,
    ) -> Result<Option<ActorRef<P>>, ActorError> {
        let state = self.state.read().unwrap_or_else(|p| p.into_inner());
        let Some(entry) = state.entries.get(name) else {
            return Ok(None);
        };
        if entry.protocol_id != P::PROTOCOL_ID {
            return Err(ActorError::with_message(
                ErrorCode::ProtocolMismatch,
                format!(
                    "actor `{name}` has protocol id {}, expected {} ({})",
                    entry.protocol_id,
                    P::PROTOCOL_ID,
                    P::WIRE_NAME
                ),
            ));
        }
        let cloned = entry
            .strong_ref
            .downcast_ref::<ActorRef<P>>()
            .cloned()
            .ok_or_else(|| ActorError::new(ErrorCode::ProtocolMismatch))?;
        Ok(Some(cloned))
    }

    /// Permanently closes the table and clears all remaining entries (detaching
    /// hooks and dropping strong refs strictly outside the lock).
    pub(crate) fn clear_all(&self) {
        let (dropped, detached): (Vec<Box<dyn Any + Send + Sync>>, Vec<TerminateAttachment>) = {
            let mut state = self.state.write().unwrap_or_else(|p| p.into_inner());
            state.closed = true;
            state.by_addr.clear();
            let det = state
                .hooks
                .drain()
                .filter_map(|(_, slot)| slot.attachment)
                .collect();
            let refs = state
                .entries
                .drain()
                .map(|(_, entry)| entry.strong_ref)
                .collect();
            (refs, det)
        };
        for att in detached {
            att.detach();
        }
        drop(dropped);
    }

    /// Returns the number of currently registered names (for tests/diagnostics).
    #[allow(dead_code)]
    pub(crate) fn len(&self) -> usize {
        self.state
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .entries
            .len()
    }
}

fn remove_alias_from_index(
    state: &mut NameTableState,
    addr: ActorAddr,
    name: &str,
) -> Option<TerminateAttachment> {
    if let Some(names) = state.by_addr.get_mut(&addr) {
        if let Some(pos) = names.iter().position(|n| n.as_ref() == name) {
            names.swap_remove(pos);
        }
        if names.is_empty() {
            state.by_addr.remove(&addr);
            return state.hooks.remove(&addr).and_then(|slot| slot.attachment);
        }
    }
    None
}

fn remove_all_for_addr(
    state_arc: &RwLock<NameTableState>,
    addr: ActorAddr,
) -> Vec<Box<dyn Any + Send + Sync>> {
    let mut state = state_arc.write().unwrap_or_else(|p| p.into_inner());
    state.hooks.remove(&addr);
    let Some(aliases) = state.by_addr.remove(&addr) else {
        return Vec::new();
    };
    let mut dropped = Vec::with_capacity(aliases.len());
    for alias in aliases {
        if let Some(entry) = state.entries.remove(alias.as_ref()) {
            dropped.push(entry.strong_ref);
        }
    }
    dropped
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::id::{ActorId, CodecId, NodeId, ProtocolVersion};
    use crate::mailbox::WakeSlot;
    use crate::protocol::{Payload, stable_protocol_id};
    use crate::request::promise::RawReplyRoute;
    use crate::runtime::control_block::HostAnchor;

    #[derive(Debug)]
    enum DummyProto {
        Ping,
    }

    impl Protocol for DummyProto {
        const WIRE_NAME: &'static str = "raf.test.nametable.dummy";
        const PROTOCOL_ID: ProtocolId = stable_protocol_id(Self::WIRE_NAME);
        const PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion::V1;
        const CODEC_ID: CodecId = CodecId::WINCODE_SERDE;
        type BlockingMessage = Self;
        fn into_blocking_message(payload: Payload<Self>, _: Option<RawReplyRoute>) -> Self {
            match payload {
                Payload::Owned(v) => v,
                Payload::Shared(_) => Self::Ping,
            }
        }
    }

    #[test]
    fn unregister_rejects_exported_entries_while_remove_exported_succeeds() {
        let table = NameTable::new();
        let addr = ActorAddr::new(NodeId(1), ActorId(100));
        let (strong, _anchor) =
            HostAnchor::<DummyProto, ()>::allocate(addr, None, WakeSlot::new_async(), ());
        let actor_ref = ActorRef::from_local(strong);

        table
            .insert_entry("svc.remote".to_owned(), actor_ref.clone(), true)
            .unwrap();
        assert_eq!(
            table.unregister("svc.remote").unwrap_err().code,
            ErrorCode::AlreadyPublished
        );
        // Local lookup sees exported entries too!
        assert_eq!(
            table.lookup::<DummyProto>("svc.remote").unwrap().unwrap(),
            actor_ref
        );
        // Dedicated remove_exported succeeds!
        assert_eq!(table.remove_exported("svc.remote").unwrap(), addr);
        assert!(table.lookup::<DummyProto>("svc.remote").unwrap().is_none());
        assert_eq!(actor_ref.local_weak_header().on_terminate_len(), 0);
    }

    #[test]
    fn name_table_register_unregister_churn_leaves_zero_terminate_hooks() {
        let table = NameTable::new();
        let addr = ActorAddr::new(NodeId(1), ActorId(101));
        let (strong, _anchor) =
            HostAnchor::<DummyProto, ()>::allocate(addr, None, WakeSlot::new_async(), ());
        let actor_ref = ActorRef::from_local(strong);
        let hdr = actor_ref.local_weak_header();

        for i in 0..10_000u32 {
            let alias = format!("alias-{i}");
            table.register(alias.clone(), actor_ref.clone()).unwrap();
            assert_eq!(hdr.on_terminate_len(), 1);
            table.unregister(&alias).unwrap();
            assert_eq!(hdr.on_terminate_len(), 0);
        }

        // Multiple aliases share 1 hook; removing 1 keeps it, removing last detaches it.
        table.register("a1".to_owned(), actor_ref.clone()).unwrap();
        table.register("a2".to_owned(), actor_ref.clone()).unwrap();
        assert_eq!(hdr.on_terminate_len(), 1);
        table.unregister("a1").unwrap();
        assert_eq!(hdr.on_terminate_len(), 1);
        table.unregister("a2").unwrap();
        assert_eq!(hdr.on_terminate_len(), 0);

        // `clear_all()` also detaches every hook cleanly and seals the table (`R3`).
        table.register("b1".to_owned(), actor_ref.clone()).unwrap();
        assert_eq!(hdr.on_terminate_len(), 1);
        table.clear_all();
        assert_eq!(hdr.on_terminate_len(), 0);
        assert_eq!(
            table
                .register("post-shutdown".to_owned(), actor_ref.clone())
                .unwrap_err()
                .code,
            ErrorCode::ActorSystemShutdown
        );
        assert_eq!(hdr.on_terminate_len(), 0);
    }

    #[test]
    fn r2_name_table_rejects_closed_actor_in_on_exit_without_leaking_entry() {
        let table = NameTable::new();
        let addr = ActorAddr::new(NodeId(1), ActorId(102));
        let (strong, anchor) =
            HostAnchor::<DummyProto, ()>::allocate(addr, None, WakeSlot::new_async(), ());
        let actor_ref = ActorRef::from_local(strong);
        let hdr = actor_ref.local_weak_header();

        // Simulate `on_exit` window: `CLOSED_BIT` set (`upgrade() == None`) while
        // `terminated_reason` is still `None` (before `notify_terminated()`).
        anchor.header().mark_closed();
        assert!(actor_ref.downgrade().upgrade().is_none());

        let err = table
            .register("during-exit".to_owned(), actor_ref.clone())
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::UnknownActor);
        assert!(table.lookup::<DummyProto>("during-exit").unwrap().is_none());
        assert_eq!(hdr.on_terminate_len(), 0);
    }
}
