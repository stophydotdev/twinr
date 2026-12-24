//! Properties of undoing content codings: any stack of up to five decodes back to the body,
//! a longer one fails whatever its bytes, and the budget is never charged past the limit.

use std::io::Write;

use bytes::Bytes;
use flate2::Compression;
use flate2::write::{GzEncoder, ZlibEncoder};
use proptest::prelude::*;
use ruzstd::encoding::{CompressionLevel, compress_to_vec};

use super::{MAX_CODINGS, decode, decode_charged};
use crate::Error;

#[derive(Clone, Copy, Debug)]
enum Layer {
    Gzip,
    Deflate,
    Zstd,
}

impl Layer {
    fn apply(self, body: &[u8]) -> Vec<u8> {
        match self {
            Self::Gzip => {
                let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
                encoder.write_all(body).unwrap();
                encoder.finish().unwrap()
            }
            Self::Deflate => {
                let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
                encoder.write_all(body).unwrap();
                encoder.finish().unwrap()
            }
            Self::Zstd => compress_to_vec(body, CompressionLevel::Fastest),
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Gzip => "gzip",
            Self::Deflate => "deflate",
            Self::Zstd => "zstd",
        }
    }
}

fn layers(most: usize) -> impl Strategy<Value = Vec<Layer>> {
    let layer = prop_oneof![Just(Layer::Gzip), Just(Layer::Deflate), Just(Layer::Zstd)];
    proptest::collection::vec(layer, 1..=most)
}

/// The body coded by each layer in turn, and its `content-encoding`: the first coding applied
/// first, each name in a case of `shout`'s choosing, with empty elements and spaces between.
fn coded(body: &[u8], layers: &[Layer], shout: &[bool]) -> (Bytes, String) {
    let coded = layers
        .iter()
        .fold(body.to_vec(), |body, layer| layer.apply(&body));
    let names = layers
        .iter()
        .zip(shout.iter().cycle())
        .map(|(layer, &shout)| {
            let name = layer.name();
            if shout {
                name.to_ascii_uppercase()
            } else {
                name.to_owned()
            }
        });
    (Bytes::from(coded), names.collect::<Vec<_>>().join(" , ,"))
}

fn body() -> impl Strategy<Value = Vec<u8>> {
    let text = proptest::collection::vec(prop_oneof![Just(b'a'), Just(b'b'), Just(b' ')], 1..4_000);
    prop_oneof![proptest::collection::vec(any::<u8>(), 1..2_000), text]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn up_to_five_codings_decode_back_to_the_body(
        body in body(),
        layers in layers(MAX_CODINGS),
        shout in proptest::collection::vec(any::<bool>(), 1..4),
    ) {
        let (coded, header) = coded(&body, &layers, &shout);
        prop_assert_eq!(decode(coded, &header, 1 << 20).unwrap(), Bytes::from(body));
    }

    #[test]
    fn more_than_five_codings_fail_whatever_the_bytes(
        body in proptest::collection::vec(any::<u8>(), 1..64),
        layers in layers(12).prop_filter("more than five", |layers| layers.len() > MAX_CODINGS),
    ) {
        let header: Vec<&str> = layers.iter().map(|layer| layer.name()).collect();
        let decoded = decode(Bytes::from(body), &header.join(","), 1 << 20);
        let refused = matches!(decoded, Err(Error::Decode { coding: "content-encoding", .. }));
        prop_assert!(refused, "{:?}", decoded);
    }

    #[test]
    fn the_budget_is_never_charged_past_the_limit_and_a_body_whose_every_layer_fits_decodes(
        body in body(),
        layers in layers(3),
        limit in 0..6_000_usize,
    ) {
        let (coded, header) = coded(&body, &layers, &[false]);
        let mut most = 0;
        let mut charge = |held: usize| {
            most = most.max(held);
            Ok(())
        };
        let decoded = decode_charged(coded, &header, limit, &mut charge);
        prop_assert!(most <= limit, "charged {most} past {limit}");
        let mut under = body.clone();
        let mut fits = true;
        for layer in &layers {
            fits &= under.len() <= limit;
            under = layer.apply(&under);
        }
        if fits {
            prop_assert_eq!(decoded.unwrap(), Bytes::from(body));
        } else if body.len() > limit {
            prop_assert!(decoded.is_err());
        }
    }
}
