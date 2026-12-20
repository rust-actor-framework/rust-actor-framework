# Multicast and Broadcast Specification

[Specification index](../README.md)

## 1. Scope

RAF provides actor-centric multicast and broadcast facilities without recreating a separate distributed group system or embedding a full reactive stream implementation in the core.

The principal types are:

- `Multicaster<P>` for embedding fan-out into an actor or another application object.
- `BroadcastActor<P>` for hosting a subscription topic as an ordinary actor.
- `BroadcastMessage<P>` for subscribe, unsubscribe, and publication messages.
- `GroupRef<P>` as a typed convenience alias for the broadcast actor reference.

Only protocol variants explicitly marked `#[broadcast]` participate in this model. Request variants and unrelated private one-way variants cannot accidentally be used as broadcasts.

## 2. `Multicaster<P>`

A multicaster stores strongly typed subscribers and supports:

- `subscribe` and `unsubscribe`;
- `push` when there is no host actor context;
- `push_from(ctx, ...)` when the host actor's address should be recorded as the broadcaster;
- Aggregate delivery reporting through `BroadcastReport`.

### Subscription Ownership

Subscriptions hold strong `ActorRef<P>` references. A live but otherwise unreferenced subscriber therefore remains alive until it is unsubscribed, quits, is killed, or its remote link fails.

This is intentional: subscription ownership must not silently disappear because an external variable was dropped. Applications must explicitly release subscriptions when they are no longer needed.

### Lifecycle Cleanup

Subscription setup attaches lightweight termination callbacks to local actor control blocks or remote proxy control blocks.

- A terminated member is marked inactive and removed lazily during later subscription or push work.
- The host object does not need to implement a special `on_watched_down` hook merely to clean its subscriber set.
- Termination callback detachment and member removal avoid leaving stale hooks on long-lived actors.
- Remote proxy termination follows the same cleanup boundary as other proxy lifecycle events.

## 3. `BroadcastActor<P>`

`BroadcastActor<P>` is an ordinary actor that owns a `Multicaster<P>` and handles:

```text
Subscribe(member)
Unsubscribe(addr)
Publish(payload)
```

Its protocol identity is derived deterministically from the underlying protocol identity rather than Rust's process-local type-name representation. This lets nodes agree on the broadcast actor's protocol without creating a separate global group registry.

A remote node obtains the broadcast actor through normal remote lookup or default publication and can pass an exported subscriber reference through the normal actor-reference codec path.

## 4. Delivery Semantics

Broadcast delivery is:

- One-way and at-most-once.
- Performed independently for each member.
- Based on a membership snapshot taken for the fan-out operation.
- Isolated across members: one closed or full mailbox does not block delivery to all other members.

A full or closed member is skipped or reported according to the delivery result. The publisher does not wait for members to handle the payload, and a slow member does not implicitly exert backpressure on the publisher.

`BroadcastReport` distinguishes accepted, full, and closed outcomes. **Accepted means accepted by the local mailbox or outbound transport queue; it does not prove that the destination has processed the message.**

Detailed rejection diagnostics use trace-level dead-letter logging rather than a new reliable broadcast queue.

## 5. Payload Sharing and Remote Fan-Out

- Local event actors receive `&T` for a broadcast payload, avoiding a business-value `Clone` per member.
- Blocking actors receive `Shared<T>`, which provides read-only access through `Deref`.
- A shared payload does not serialize the internal state of its `Arc`; only the logical message is encoded.
- Large remote broadcasts can be encoded once and share a `Bytes` payload across per-connection segmented frames.
- Vectored writes combine frame headers and shared payloads without requiring another full payload copy.

These mechanisms reduce allocation and copying, but do not change the at-most-once delivery guarantee.

## 6. Failure and Scaling Limits

- A `BroadcastActor` is an ordinary actor and therefore a single failure domain. RAF does not replicate it or provide consensus-based group membership.
- There is no reliable or exactly-once broadcast protocol.
- Different remote connections and routes do not establish a global message order.
- Unbounded member sets and urgent floods require application-level capacity planning.
- Scatter-gather request coordination is provided by separate request/fan-out facilities, not embedded into the multicast hot path.

Tests should cover empty groups, duplicate subscriptions, explicit unsubscribe, member termination, full and closed mailboxes, local and remote subscribers, payload sharing, and zero residual termination hooks after cleanup.
