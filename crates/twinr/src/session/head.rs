use std::sync::{Arc, Mutex, PoisonError};

use crate::h2::{Field, Prepared};
use crate::hints::is_client_hint;
use bytes::Bytes;

/// The header fields a request sent, in order.
pub(crate) struct Head {
    pub(super) prepared: Prepared,
    hints: Vec<Bytes>,
}

impl Head {
    pub(super) fn new(headers: Vec<Field>) -> Arc<Self> {
        let hints = headers.iter().filter(|field| is_client_hint(field));
        Arc::new(Self {
            hints: hints.map(|field| field.name.clone()).collect(),
            prepared: Prepared::new(headers),
        })
    }

    /// Whether the request sent the client hint `name`.
    pub(crate) fn sent_hint(&self, name: &str) -> bool {
        self.hints.iter().any(|hint| hint == name.as_bytes())
    }
}

/// The last HTTP/2 head a session sent and what it was made from. A session mostly sends the same
/// head again, so it is ordered, checked and encoded once.
#[derive(Default)]
pub(crate) struct Heads(Mutex<Option<Kept>>);

struct Kept {
    post: bool,
    given: Vec<Field>,
    head: Arc<Head>,
}

impl Heads {
    /// The head `order` makes from `given`: the kept one when it was made from the same fields
    /// for the same `kind` of request. Without a kind it is made anew and not kept.
    pub(super) fn get(
        &self,
        kind: Option<bool>,
        given: Vec<Field>,
        order: impl FnOnce(Vec<Field>) -> Vec<Field>,
    ) -> Arc<Head> {
        let Some(post) = kind else {
            return Head::new(order(given));
        };
        let mut kept = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(kept) = kept
            .as_ref()
            .filter(|kept| kept.post == post && kept.given == given)
        {
            return Arc::clone(&kept.head);
        }
        let head = Head::new(order(given.clone()));
        *kept = Some(Kept {
            post,
            given,
            head: Arc::clone(&head),
        });
        head
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::Heads;
    use crate::h2::Field;

    #[test]
    fn a_head_is_kept_only_for_the_same_fields_and_kind_of_request() {
        let heads = Heads::default();
        let get = |kind, cookie| {
            let given = vec![Field::new("cookie", cookie)];
            heads.get(kind, given, |given| given)
        };
        let first = get(Some(false), "a=1");
        assert!(Arc::ptr_eq(&first, &get(Some(false), "a=1")));
        for (kind, cookie) in [(Some(true), "a=1"), (Some(false), "a=2"), (None, "a=2")] {
            let before = get(Some(false), "a=1");
            assert!(
                !Arc::ptr_eq(&before, &get(kind, cookie)),
                "{kind:?} {cookie}"
            );
        }
    }
}
