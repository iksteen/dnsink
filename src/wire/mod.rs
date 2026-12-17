//! DNS wire format: parsing and serialization.
//!
//! Everything in here handles untrusted bytes. Parsers are bounds-checked,
//! never panic, and reject malformed input with a [`WireError`].

mod builder;
mod error;
mod header;
mod message;
mod name;
pub mod rdata;
mod reader;
mod types;

pub use builder::{MessageBuilder, PushError, Section};
pub use error::WireError;
pub use header::{Header, Opcode, Rcode};
pub use message::{Edns, EdnsOption, Message, Question, Record};
pub use name::{MAX_LABEL_LEN, MAX_NAME_LEN, Name, NameError};
pub use rdata::{RData, TypeBitmap};
pub use reader::Reader;
pub use types::{Class, RType};

/// Default EDNS UDP payload size (DNS Flag Day 2020).
pub const DEFAULT_EDNS_UDP_SIZE: u16 = 1232;

/// Maximum DNS message size over a stream transport.
pub const MAX_MESSAGE_LEN: usize = 65535;
