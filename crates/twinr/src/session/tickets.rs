use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use twinr_tls::{Tickets, TlsConnector};

use crate::pool::Route;

/// How many routes keep tickets, the least recently dialed dropped first: Chrome's
/// `SSLClientSessionCache` limit.
const MAX_ROUTES: usize = 1024;

/// What lets a session resume TLS where it connected before, by [`Route`]: host, port, and proxy
/// with its credentials, as Chrome keys its cache. A ticket ties two connections to one client, so
/// this lives in one session, its forks included since they share its connections, and a ticket
/// earned through one proxy is never shown through another.
#[derive(Default)]
pub(crate) struct TicketCache(Mutex<Routes>);

#[derive(Default)]
struct Routes {
    dialed: u64,
    kept: HashMap<Route, (Arc<Tickets>, u64)>,
}

impl TicketCache {
    /// The tickets for `route`, none yet when it is new.
    pub(super) fn on(&self, route: &Route, connector: &Arc<TlsConnector>) -> Arc<Tickets> {
        let mut routes = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let Routes { dialed, kept } = &mut *routes;
        *dialed += 1;
        if let Some((tickets, last)) = kept.get_mut(route) {
            *last = *dialed;
            return Arc::clone(tickets);
        }
        if kept.len() >= MAX_ROUTES {
            let oldest = kept.values().map(|(_, last)| *last).min();
            kept.retain(|_, (_, last)| Some(*last) != oldest);
        }
        let host = route.origin.host.as_str();
        let tickets = Arc::new(Tickets::new(Arc::clone(connector), host));
        kept.insert(route.clone(), (Arc::clone(&tickets), *dialed));
        tickets
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use twinr_tls::{Roots, TlsConnector};

    use super::{MAX_ROUTES, TicketCache};
    use crate::pool::{Origin, Route};

    fn route(port: usize) -> Route {
        let origin = Origin {
            tls: true,
            host: "example.test".to_owned(),
            port: u16::try_from(port).unwrap(),
        };
        Route {
            origin,
            proxy: None,
            private: false,
        }
    }

    #[test]
    fn the_least_recently_dialed_route_past_the_limit_loses_its_tickets() {
        let spec = crate::tests::chromium().tls;
        let connector = Arc::new(TlsConnector::new(&spec, &Roots::Chrome).unwrap());
        let cache = TicketCache::default();
        let on = |port| cache.on(&route(port), &connector);
        let (first, second) = (on(0), on(1));
        for port in 2..MAX_ROUTES {
            on(port);
        }
        assert!(Arc::ptr_eq(&first, &on(0)));
        on(MAX_ROUTES);
        assert!(Arc::ptr_eq(&first, &on(0)));
        assert!(!Arc::ptr_eq(&second, &on(1)));
        assert_eq!(cache.0.lock().unwrap().kept.len(), MAX_ROUTES);
    }
}
