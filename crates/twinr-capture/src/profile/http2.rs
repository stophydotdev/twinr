use twinr::h2::frame::{
    Priority, PriorityFrame, Setting, SettingId, StreamId, Weight, WindowIncrement,
};
use twinr::h2::{
    Dependency, H2Spec, HeadersPriority, HpackPolicy, Indexing, PseudoHeader, PseudoOrder,
};

use crate::Error;
use crate::http2::{Body, HeaderBlock, HeaderField, Http2Capture, Representation};

const ACK: u8 = 0x1;

pub(super) fn spec(golden: &Http2Capture, base: &H2Spec) -> Result<H2Spec, Error> {
    let request = golden
        .request()
        .ok_or_else(|| profile("the golden capture holds no request"))?;
    let opening = golden
        .frames
        .iter()
        .take_while(|frame| frame.body.header_block().is_none());
    let mut spec = base.clone();
    spec.settings = Vec::new();
    spec.connection_window_increment = None;
    spec.priority_frames = Vec::new();
    let mut settings_seen = false;
    for frame in opening {
        match &frame.body {
            Body::Settings(settings) if frame.flags & ACK == 0 && !settings_seen => {
                settings_seen = true;
                spec.settings = settings
                    .iter()
                    .copied()
                    .map(setting)
                    .collect::<Result<_, _>>()?;
            }
            Body::Increment(increment) if frame.stream_id == 0 => {
                spec.connection_window_increment = WindowIncrement::new(*increment);
            }
            Body::Priority(priority) => {
                let stream_id = StreamId::new(frame.stream_id)
                    .ok_or_else(|| profile("PRIORITY on stream 0"))?;
                let priority = Priority {
                    exclusive: priority.exclusive,
                    dependency: StreamId::new(priority.depends_on),
                    weight: weight(priority.weight)?,
                };
                spec.priority_frames.push(PriorityFrame {
                    stream_id,
                    priority,
                });
            }
            Body::Settings(_) | Body::Increment(_) | Body::Headers(_) | Body::Payload(_) => {}
        }
    }
    spec.first_stream_id = first_stream_id(golden, &spec.priority_frames);
    spec.headers_priority = match (request.priority, base.headers_priority) {
        (Some(priority), Some(policy)) => Some(HeadersPriority {
            exclusive: priority.exclusive,
            dependency: match policy.dependency {
                Dependency::LatestOpen => Dependency::LatestOpen,
                Dependency::Root | Dependency::Stream(_) => {
                    StreamId::new(priority.depends_on).map_or(Dependency::Root, Dependency::Stream)
                }
            },
            weight: weight(priority.weight)?,
        }),
        (None, _) => None,
        (Some(_), None) => return Err(profile("the base profile has no dependency policy")),
    };
    spec.pseudo_order = pseudo_order(request)?;
    if let Some(field) = request
        .fields
        .iter()
        .find(|field| !follows(&base.hpack, field))
    {
        let name = &field.name;
        return Err(Error::Profile(format!(
            "{name} breaks the base profile's HPACK policy"
        )));
    }
    Ok(spec)
}

/// The stream of the first request, when the PRIORITY frames before it do not imply it.
fn first_stream_id(golden: &Http2Capture, frames: &[PriorityFrame]) -> Option<StreamId> {
    let mut frames_with_blocks = golden.frames.iter();
    let first = frames_with_blocks.find(|frame| frame.body.header_block().is_some());
    let first = StreamId::new(first?.stream_id)?;
    let implied = frames.iter().map(|frame| frame.stream_id.get());
    let implied = implied.max().map_or(1, |highest| (highest + 2) | 1);
    (first.get() != implied).then_some(first)
}

fn pseudo_order(request: &HeaderBlock) -> Result<PseudoOrder, Error> {
    let known = [
        PseudoHeader::Method,
        PseudoHeader::Authority,
        PseudoHeader::Scheme,
        PseudoHeader::Path,
    ];
    let pseudo = request
        .fields
        .iter()
        .filter(|field| field.name.starts_with(':'));
    let order = pseudo.map(|field| {
        let named = known.into_iter().find(|header| header.name() == field.name);
        named.ok_or_else(|| Error::Profile(format!("unknown pseudo-header {}", field.name)))
    });
    let order = order.collect::<Result<Vec<_>, _>>()?;
    PseudoOrder::try_from(order).map_err(profile)
}

fn follows(policy: &HpackPolicy, field: &HeaderField) -> bool {
    let indexing = match field.hpack {
        Representation::Indexed => return true,
        Representation::IncrementalIndexing => Indexing::Incremental,
        Representation::WithoutIndexing => Indexing::WithoutIndexing,
        Representation::NeverIndexed => Indexing::NeverIndexed,
    };
    let coded = |text: &str, huffman: Option<bool>| {
        huffman.is_none_or(|huffman| huffman == policy.use_huffman(text.as_bytes()))
    };
    policy.indexing(field.name.as_bytes(), field.value.as_bytes()) == indexing
        && coded(&field.value, field.value_huffman)
        && coded(&field.name, field.name_huffman)
}

fn setting(setting: crate::http2::Setting) -> Result<Setting, Error> {
    Setting::new(SettingId(setting.id), setting.value)
        .map_err(|_| profile("a setting out of range"))
}

fn weight(weight: u16) -> Result<Weight, Error> {
    Weight::try_from(weight).map_err(profile)
}

fn profile(reason: &str) -> Error {
    Error::Profile(reason.to_owned())
}
