use super::{prefix_int, prefix_string};

#[derive(Debug, PartialEq)]
pub enum ParseError {
    Integer(prefix_int::Error),
    String(prefix_string::Error),
    InvalidPrefix(u8),
    InvalidBase(isize),
}

impl From<prefix_int::Error> for ParseError {
    fn from(e: prefix_int::Error) -> Self {
        ParseError::Integer(e)
    }
}

impl From<prefix_string::Error> for ParseError {
    fn from(e: prefix_string::Error) -> Self {
        ParseError::String(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_prefix_int_error_wraps_integer_variant() {
        let e: ParseError = prefix_int::Error::Overflow.into();
        assert_eq!(e, ParseError::Integer(prefix_int::Error::Overflow));

        let e: ParseError = prefix_int::Error::UnexpectedEnd.into();
        assert_eq!(e, ParseError::Integer(prefix_int::Error::UnexpectedEnd));
    }

    #[test]
    fn from_prefix_string_error_wraps_string_variant() {
        let e: ParseError = prefix_string::Error::UnexpectedEnd.into();
        assert_eq!(e, ParseError::String(prefix_string::Error::UnexpectedEnd));
    }

    #[test]
    fn invalid_prefix_and_base_variants_are_distinct() {
        assert_eq!(
            ParseError::InvalidPrefix(0x42),
            ParseError::InvalidPrefix(0x42)
        );
        assert_ne!(
            ParseError::InvalidPrefix(0x42),
            ParseError::InvalidPrefix(0x43)
        );
        assert_eq!(ParseError::InvalidBase(-7), ParseError::InvalidBase(-7));
        assert_ne!(ParseError::InvalidBase(-7), ParseError::InvalidBase(7));
    }
}
