//! Request header lists: the persona's template, filled in and ordered the way the browser sends them.

use bytes::Bytes;
use twinr_h2::Field;

use crate::persona::HeaderSlot;

/// A template header for one session: its name and its default value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Slot {
    pub(crate) name: Bytes,
    pub(crate) value: Option<Bytes>,
}

impl From<&HeaderSlot> for Slot {
    fn from(slot: &HeaderSlot) -> Self {
        Self {
            name: Bytes::copy_from_slice(slot.name.as_str().as_bytes()),
            value: slot.value.clone().map(Bytes::from),
        }
    }
}

/// The header fields of one request in browser order: each template header with the value `given`
/// sets for it, else its default, then every `given` header the template does not name, in order.
pub(crate) fn ordered(template: &[Slot], given: &[Field]) -> Vec<Field> {
    let from_template = template.iter().filter_map(|slot| {
        given
            .iter()
            .find(|field| field.name == slot.name)
            .map(|field| field.value.clone())
            .or_else(|| slot.value.clone())
            .map(|value| Field {
                name: slot.name.clone(),
                value,
            })
    });
    let unlisted = given
        .iter()
        .filter(|field| !template.iter().any(|slot| slot.name == field.name))
        .cloned();
    from_template.chain(unlisted).collect()
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use twinr_h2::Field;

    use super::{Slot, ordered};

    fn slot(name: &'static str, value: Option<&'static str>) -> Slot {
        Slot {
            name: Bytes::from_static(name.as_bytes()),
            value: value.map(|value| Bytes::from_static(value.as_bytes())),
        }
    }

    fn names(fields: &[Field]) -> Vec<String> {
        fields.iter().map(|field| format!("{field:?}")).collect()
    }

    #[test]
    fn given_headers_fill_their_slot_and_unlisted_ones_go_last() {
        let template = [
            slot("user-agent", Some("ua")),
            slot("referer", None),
            slot("accept", Some("*/*")),
            slot("cookie", None),
            slot("priority", Some("u=0, i")),
        ];
        let given = [
            Field::new("x-extra", "1"),
            Field::new("cookie", "a=1"),
            Field::new("accept", "text/html"),
        ];
        assert_eq!(
            names(&ordered(&template, &given)),
            [
                "user-agent: ua",
                "accept: text/html",
                "cookie: a=1",
                "priority: u=0, i",
                "x-extra: 1"
            ]
        );
    }
}
