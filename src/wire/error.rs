use thiserror::Error;

/// Error produced while parsing untrusted wire-format data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum WireError {
    #[error("unexpected end of data")]
    Truncated,
    #[error("label longer than 63 bytes")]
    LabelTooLong,
    #[error("name longer than 255 bytes")]
    NameTooLong,
    #[error("unsupported label type")]
    BadLabelType,
    #[error("compression pointer does not point strictly backwards")]
    BadPointer,
    #[error("too many compression pointers")]
    TooManyPointers,
    #[error("compression not allowed here")]
    CompressionNotAllowed,
    #[error("rdata length does not match its contents")]
    RdataLength,
    #[error("malformed rdata: {0}")]
    BadRdata(&'static str),
    #[error("more than one OPT record")]
    MultipleOpt,
    #[error("malformed OPT record")]
    BadOpt,
}
