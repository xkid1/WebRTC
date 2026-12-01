//! SDP (RFC 8866) parsing and serialization, plus JSEP-style answer
//! generation for an ICE-lite media server ([`answer`]).

pub mod answer;
mod model;

pub use answer::{
    build_answer, AnswerOptions, NegotiatedMedia, OutboundTrack, SERVER_CAN_BE_DTLS_CLIENT,
};
pub use model::{
    Attribute, Codec, Direction, MediaDescription, Origin, SessionDescription, SsrcInfo,
    MAX_ATTRIBUTES_PER_SECTION, MAX_CLOCK_RATE, MAX_FORMATS_PER_MEDIA, MAX_IDENTIFIER_LEN,
    MAX_SSRCS_PER_MEDIA,
};

#[cfg(test)]
mod tests;
