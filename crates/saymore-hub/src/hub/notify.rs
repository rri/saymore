// SPDX-License-Identifier: AGPL-3.0-only
//! Waking own devices that aren't open (round 7): their Web Push subscriptions, and what a hub
//! pushes. A device flags a message worth a notification when it hands it over (MSG's second
//! value: 1 a message, 2 a call), since a hub can't read it; the push carries the message as
//! it is (sealed), for the device to open, or only its conversation when it's too long.
//!
//! Push payload: `1 kind:u8 ...`; kind 1 `conv[32] message`, kind 2 (an approval waits)
//! `pool[32]`, kind 3 (a message too long to carry) `conv[32]`, kind 4 a call `conv[32] message`.

use super::*;
use crate::push::{MAX_PAYLOAD, Sub, Urgency};

impl Hub {
    /// A device of a pool this hub serves gives (or drops) its subscription.
    pub(super) fn on_push_sub(
        &mut self,
        f: &Frame,
        key: &Key,
        pool: &Hash,
        role: Role,
    ) -> Result<(), (u64, &'static str)> {
        if role != Role::Device || !self.served().contains(pool) {
            return Err((
                frame::E_DENIED,
                "only your own devices use this hub for notifications",
            ));
        }
        let endpoint = String::from_utf8(
            f.get_bytes(0)
                .map_err(|_| (frame::E_INVALID, "endpoint"))?
                .to_vec(),
        )
        .map_err(|_| (frame::E_INVALID, "endpoint"))?;
        if endpoint.is_empty() {
            let _ = self.store.drop_push_sub(key);
            return Ok(());
        }
        let p256dh = f
            .get_bytes(1)
            .map_err(|_| (frame::E_INVALID, "p256dh"))?
            .to_vec();
        let auth = f
            .get_bytes(2)
            .map_err(|_| (frame::E_INVALID, "auth"))?
            .to_vec();
        let vapid = f
            .get_bytes(3)
            .map_err(|_| (frame::E_INVALID, "vapid"))?
            .to_vec();
        let local = endpoint.starts_with("http://127.0.0.1:")
            || endpoint.starts_with("http://[::1]:")
            || endpoint.starts_with("http://localhost:");
        if endpoint.len() > 1024
            || !(endpoint.starts_with("https://") || local)
            || p256dh.len() != 65
            || auth.len() != 16
            || vapid.len() != 32
        {
            return Err((frame::E_INVALID, "subscription"));
        }
        let sub = Sub {
            device: *key,
            endpoint,
            p256dh,
            auth,
            vapid,
        };
        self.store
            .put_push_sub(pool, &sub, now_ms())
            .map_err(|_| (frame::E_INVALID, "store"))
    }

    /// Whether a device has a session here and is on screen.
    fn on_screen(&self, device: &Key) -> bool {
        self.sessions
            .values()
            .any(|s| s.visible && matches!(&s.auth, Auth::Member { key, .. } if key == device))
    }

    fn push_pool(
        &self,
        pool: &Hash,
        payload: &[u8],
        urgency: Urgency,
        topic: Option<String>,
        skip: &[Key],
    ) {
        for sub in self.store.push_subs(pool) {
            if skip.contains(&sub.device) || self.on_screen(&sub.device) {
                continue;
            }
            self.pusher
                .push(sub, payload.to_vec(), urgency, topic.clone());
        }
    }

    /// A new message a device flagged (`level` 1, a call 2): every other member pool's devices
    /// with a subscription here hear of it.
    pub(super) fn notify_msg(&self, m: &Message, bytes: &[u8], level: u64) {
        let call = level == 2;
        let mut payload = vec![1, if call { 4 } else { 1 }];
        payload.extend_from_slice(&m.conv);
        if bytes.len() + payload.len() <= MAX_PAYLOAD {
            payload.extend_from_slice(bytes);
        } else {
            payload[1] = 3;
        }
        let urgency = if call { Urgency::Call } else { Urgency::Normal };
        for pool in self.store.members(&m.conv, true) {
            if pool != m.pool {
                self.push_pool(&pool, &payload, urgency, None, &[]);
            }
        }
    }

    /// A recovery change waits for votes: the pool's devices that haven't voted hear of it.
    pub(super) fn notify_approval(&self, pool: &Hash, voted: &[Key]) {
        let mut payload = vec![1, 2];
        payload.extend_from_slice(pool);
        self.push_pool(
            pool,
            &payload,
            Urgency::Normal,
            Some("approval".into()),
            voted,
        );
    }
}
