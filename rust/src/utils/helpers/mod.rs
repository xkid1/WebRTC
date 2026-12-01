//! Small, dependency-free helpers shared by protocol modules.

pub mod bytes;
pub mod crc32;
pub mod random;
pub mod time;

pub use bytes::{ByteReader, ByteWriter};
pub use crc32::crc32;
