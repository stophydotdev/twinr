use std::sync::Once;
use std::thread;

use crate::tls::Roots;

/// Set once the trust anchors, the Chrome Root Store and the verdict automaton are built or
/// being built: by [`warm`] on its caller's thread, or by the first session built in this
/// process on a thread of their own while its first connection is dialed.
static WARMED: Once = Once::new();

fn tables(bundled_roots: bool) {
    crate::tls::warm_anchors();
    if bundled_roots {
        crate::tls::warm_roots();
    }
    crate::verdict::warm();
}

/// Builds now, on this thread, the tables a session's first connection and first verdict read,
/// the bundled roots and trust anchors and the wall rules, which [`SessionBuilder::build`](crate::SessionBuilder::build)
/// otherwise starts building on a thread of its own. A process that forks after building a
/// session, as gunicorn's `--preload` does, calls this before it: a child forked while that
/// thread was building a table would wait on it forever. Only the first call does any work.
pub fn warm() {
    WARMED.call_once(|| tables(true));
}

/// Starts building the tables on a thread of their own, unless they are built or being built,
/// so the first session's first connection does not wait for them. The bundled roots are left out
/// when that session trusts others: a later one that needs them builds them itself.
pub(super) fn in_background(roots: &Roots) {
    let bundled = *roots == Roots::Chrome;
    WARMED.call_once(|| {
        let named = thread::Builder::new().name("twinr-warm".into());
        drop(named.spawn(move || tables(bundled)));
    });
}
