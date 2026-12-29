use core::convert::TryFrom;

use nom::{
    bytes::complete::take,
    number::complete::{be_u32, le_u8},
};

use crate::{bolos::c_zemu_log_stack, check_canary};

use super::{ClarityName, ContractPrincipal, ParserError, StandardPrincipal};

// Big ints size in bytes
pub const BIG_INT_SIZE: usize = core::mem::size_of::<u128>();

// Maximum number of items allowed in a list or tuple to prevent DoS attacks
// via excessively long parsing loops
pub const MAX_LIST_ITEMS: u32 = 256;
pub const MAX_TUPLE_PAIRS: u32 = 256;
mod int;
mod string;
mod tuple;
pub use int::{Int128, UInt128};
pub use string::*;
pub use tuple::*;

#[repr(C)]
#[derive(Debug, Clone, PartialEq, Copy)]
pub struct Value<'a>(pub &'a [u8]);

#[repr(u8)]
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum ValueId {
    Int = 0x00,
    UInt = 0x01,
    Buffer = 0x02,
    BoolTrue = 0x03,
    BoolFalse = 0x04,
    StandardPrincipal = 0x05,
    ContractPrincipal = 0x06,
    ResponseOk = 0x07,
    ResponseErr = 0x08,
    OptionalNone = 0x09,
    OptionalSome = 0x0a,
    List = 0x0b,
    Tuple = 0x0c,
    StringAscii = 0x0d,
    StringUtf8 = 0x0e,
}

impl TryFrom<u8> for ValueId {
    type Error = ParserError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x00..=0x0e => unsafe { Ok(core::mem::transmute::<u8, ValueId>(value)) },
            _ => Err(ParserError::UnexpectedType),
        }
    }
}

impl ValueId {
    pub fn from_bytes(bytes: &[u8]) -> Result<(&[u8], Self), nom::Err<ParserError>> {
        let (rem, id) = le_u8(bytes)?;
        let value_id = Self::try_from(id)?;

        Ok((rem, value_id))
    }
}

impl<'a> Value<'a> {
    pub fn from_bytes<const MAX_DEPTH: u8>(
        bytes: &'a [u8],
    ) -> Result<(&'a [u8], Self), nom::Err<ParserError>> {
        c_zemu_log_stack("Value::from_bytes\x00");
        check_canary!();

        let len = Self::value_len::<MAX_DEPTH>(bytes)?;
        take(len)(bytes).map(|(rem, v)| (rem, Self(v)))
    }

    pub fn value_id(&self) -> ValueId {
        // should not panic as Value was already parsed
        ValueId::try_from(self.0[0]).unwrap()
    }

    // returns the bytes that represent the Value data
    // removing the value_id which is the first byte
    pub fn payload(&self) -> &'a [u8] {
        // wont panic as Value was already parsed
        &self.0[1..]
    }

    // return all bytes this value holds including the value_id
    pub fn bytes(&self) -> &'a [u8] {
        self.0
    }

    pub fn tuple(&'a self) -> Option<Tuple<'a>> {
        Tuple::new(self).ok()
    }

    pub fn uint(&'a self) -> Option<u128> {
        UInt128::new(self).map(|v| v.value()).ok()
    }

    pub fn int(&'a self) -> Option<i128> {
        Int128::new(self).map(|v| v.value()).ok()
    }

    pub fn string_ascii(&'a self) -> Option<StringAscii<'a>> {
        StringAscii::new(self).ok()
    }

    pub fn string_utf8(&'a self) -> Option<StringUtf8<'a>> {
        StringUtf8::new(self).ok()
    }

    pub fn value_len<const MAX_DEPTH: u8>(bytes: &'a [u8]) -> Result<usize, nom::Err<ParserError>> {
        if bytes.is_empty() {
            return Err(ParserError::UnexpectedBufferEnd.into());
        }

        Self::value_len_impl::<MAX_DEPTH>(0, bytes)
    }

    // `depth` is passed by value and raised by one on every descent into a
    // container or wrapper, so it measures true nesting. Threading a single
    // `&mut` counter only advanced on same-type nesting (a list inside a list,
    // a tuple inside a tuple), so a value that alternated a list and a tuple
    // descended without ever advancing it; it also carried over between sibling
    // values, so a wide but shallow value counted as if it were deep.
    fn value_len_impl<const MAX_DEPTH: u8>(
        depth: u8,
        bytes: &'a [u8],
    ) -> Result<usize, nom::Err<ParserError>> {
        Self::check_recursion_limit::<MAX_DEPTH>(depth)?;

        if bytes.is_empty() {
            return Ok(0);
        }

        // get value_id
        let (rem, id) = ValueId::from_bytes(bytes).map_err(|_| ParserError::UnexpectedValue)?;

        let len = match id {
            ValueId::Int | ValueId::UInt => BIG_INT_SIZE,
            ValueId::Buffer => {
                // A declared length is host-controlled, so bound it against what is actually
                // there before it is added to: `len as usize + 4` alone wraps on a 32-bit target
                // for a length near u32::MAX, and a ~4 GiB buffer would then measure as a few
                // bytes and shift every later field.
                let (rem, len) = be_u32(rem)?;
                let len = len as usize;
                if rem.len() < len {
                    return Err(ParserError::UnexpectedBufferEnd.into());
                }
                // value_len + 4-bytes
                len + 4
            }
            ValueId::BoolTrue | ValueId::BoolFalse => 0,
            ValueId::StandardPrincipal => StandardPrincipal::BYTES_LEN,
            ValueId::ContractPrincipal => {
                let (remain, _) = ContractPrincipal::read_as_bytes(rem)?;
                rem.len() - remain.len()
            }
            ValueId::OptionalNone => 0,
            ValueId::List => Self::list_len::<MAX_DEPTH>(depth, rem)?,
            ValueId::Tuple => Self::tuple_len::<MAX_DEPTH>(depth, rem)?,
            ValueId::StringAscii | ValueId::StringUtf8 => {
                let (rem, len) = be_u32(rem)?;
                if rem.len() < len as usize {
                    return Err(ParserError::UnexpectedBufferEnd.into());
                }
                if id == ValueId::StringAscii && !(rem[..len as usize]).is_ascii() {
                    return Err(ParserError::UnexpectedType.into());
                }
                len as usize + 4
            }
            // parse the other types that require recursion
            ValueId::ResponseErr | ValueId::ResponseOk | ValueId::OptionalSome => {
                if rem.is_empty() {
                    return Err(nom::Err::Error(ParserError::UnexpectedBufferEnd));
                }

                // Descend into the wrapped value one level deeper.
                Self::value_len_impl::<MAX_DEPTH>(depth + 1, rem)?
            }
        };

        // len plus clarity value type
        Ok(len + 1)
    }

    fn tuple_len<const MAX_DEPTH: u8>(
        depth: u8,
        bytes: &'a [u8],
    ) -> Result<usize, nom::Err<ParserError>> {
        // Check iteration counter
        Self::check_recursion_limit::<MAX_DEPTH>(depth)?;

        let (rem, num_pairs) = be_u32(bytes)?;

        // Limit the number of tuple pairs to prevent DoS via long parsing loops
        if num_pairs > MAX_TUPLE_PAIRS {
            return Err(ParserError::ValueOutOfRange.into());
        }

        let mut len = 0;
        let mut remain: &[u8] = rem;

        // a list of tuple pairs (ClarityName, Value)
        for _ in 0..num_pairs {
            let (rem, key) = ClarityName::read_as_bytes(remain)?;
            let key_len = key.len();

            // Each pair's value sits one level below the tuple.
            let value_len = Self::value_len_impl::<MAX_DEPTH>(depth + 1, rem)?;

            // Read out the bytes that represent the tuple pair being parsed
            // and update the remainder bytes
            let (rem, _) = take(key_len + value_len)(remain)?;
            remain = rem;

            // update our global byte-counter for this Tuple
            len += key_len + value_len;
        }

        // The total bytes for this tuple is 1-byte valueId + 4-byte tuple len + total_len inner
        // pairs, but the value-id byte is added by the caller
        Ok(len + 4)
    }

    fn list_len<const MAX_DEPTH: u8>(
        depth: u8,
        bytes: &'a [u8],
    ) -> Result<usize, nom::Err<ParserError>> {
        Self::check_recursion_limit::<MAX_DEPTH>(depth)?;

        // Read the number of items this list contains
        let (rem, num_items) = be_u32(bytes)?;

        // Limit the number of list items to prevent DoS via long parsing loops
        if num_items > MAX_LIST_ITEMS {
            return Err(ParserError::ValueOutOfRange.into());
        }

        let mut len = 0;
        let mut remain: &[u8] = rem;

        // start parsing each item
        for _ in 0..num_items {
            // Each item sits one level below the list.
            let item_len = Self::value_len_impl::<MAX_DEPTH>(depth + 1, remain)?;

            // update the raw data so, we parse the next tuple pair
            let (rem, _) = take(item_len)(remain)?;
            remain = rem;

            // update our global byte-counter for this Tuple
            len += item_len;
        }

        // The total bytes for this list are 1-byte valueId + 4-byte list_len + total_len inner
        // pairs, although the 1-byte id is added by the caller
        Ok(len + 4)
    }

    fn check_recursion_limit<const MAX_DEPTH: u8>(depth: u8) -> Result<(), ParserError> {
        // Check iteration counter
        if depth > MAX_DEPTH {
            c_zemu_log_stack("Error recursion limit reached!");
            return Err(ParserError::RecursionLimit);
        }
        Ok(())
    }
}

#[cfg(test)]
pub fn value_to_string_impl<const MAX_DEPTH: u8>(
    depth: &mut u8,
    bytes: &[u8],
) -> Result<std::string::String, nom::Err<ParserError>> {
    use nom::number::complete::{be_i128, be_u128, be_u32};
    use std::format;
    use std::string::ToString;
    use std::vec::Vec;
    if bytes.is_empty() {
        return Ok("Empty".to_string());
    }
    // get value_id
    let (rem, id) = ValueId::from_bytes(bytes).map_err(|_| ParserError::UnexpectedValue)?;
    let value_str = match id {
        ValueId::Int => {
            let (_, value) = be_i128(rem)?;
            format!("Int: {}", value)
        }
        ValueId::UInt => {
            let (_, value) = be_u128(rem)?;
            format!("UInt: {}", value)
        }
        ValueId::Buffer => {
            let (rem, len) = be_u32(rem)?;
            let buffer = &rem[..len as usize];
            format!("Buffer: \"{}\"", hex::encode(buffer))
        }
        ValueId::BoolTrue => "Bool: true".to_string(),
        ValueId::BoolFalse => "Bool: false".to_string(),
        ValueId::StandardPrincipal => {
            let (_, principal) = StandardPrincipal::from_bytes(rem)?;
            format!("StandardPrincipal: \"{}\"", hex::encode(principal.0))
        }
        ValueId::ContractPrincipal => {
            let (_, contract_principal) = ContractPrincipal::read_as_bytes(rem)?;
            format!("ContractPrincipal: \"{}\"", hex::encode(contract_principal))
        }
        ValueId::OptionalNone => "Optional: None".to_string(),
        ValueId::List => {
            let (mut remain, num_items) = be_u32(rem)?;
            let mut list_items = Vec::new();
            for _ in 0..num_items {
                *depth += 1;
                let item = value_to_string_impl::<MAX_DEPTH>(depth, remain)?;
                list_items.push(item);
                let value_len = Value::value_len_impl::<MAX_DEPTH>(*depth, remain)?;

                // Move to the next item
                let (rem, _) = take(value_len)(remain)?;
                remain = rem;
            }
            format!("List: [{}]", list_items.join(", "))
        }
        ValueId::Tuple => {
            let (mut remain, num_pairs) = be_u32(rem)?;
            let mut tuple_items = Vec::new();
            for _ in 0..num_pairs {
                let (rem, key) = ClarityName::read_as_bytes(remain)?;
                let key_str =
                    std::str::from_utf8(&key[1..]).map_err(|_| ParserError::InvalidUnicode)?;

                let value = value_to_string_impl::<MAX_DEPTH>(depth, rem)?;
                tuple_items.push(format!("{}: {}", key_str, value));

                let value_len = Value::value_len_impl::<MAX_DEPTH>(*depth, rem)?;

                // Move to the next pair
                let (rem, _) = take(key.len() + value_len)(remain)?;
                remain = rem;
            }
            format!("Tuple: {{{}}}", tuple_items.join(", "))
        }
        ValueId::StringAscii => {
            let (rem, len) = be_u32(rem)?;
            let s = std::str::from_utf8(&rem[..len as usize])
                .map_err(|_| ParserError::InvalidUnicode)?;
            format!("StringAscii: \"{}\"", s)
        }
        ValueId::StringUtf8 => {
            let (rem, len) = be_u32(rem)?;
            let s = std::str::from_utf8(&rem[..len as usize])
                .map_err(|_| ParserError::InvalidUnicode)?;
            format!("StringUtf8: \"{}\"", s)
        }
        ValueId::ResponseErr => {
            *depth += 1;
            let inner = value_to_string_impl::<MAX_DEPTH>(depth, rem)?;
            format!("ResponseErr: {}", inner)
        }
        ValueId::ResponseOk => {
            *depth += 1;
            let inner = value_to_string_impl::<MAX_DEPTH>(depth, rem)?;
            format!("ResponseOk: {}", inner)
        }
        ValueId::OptionalSome => {
            *depth += 1;
            let inner = value_to_string_impl::<MAX_DEPTH>(depth, rem)?;
            format!("Optional: Some({})", inner)
        }
    };
    Ok(value_str)
}

#[cfg(test)]
mod test {
    use super::*;

    /// A buffer whose declared length does not fit the input is rejected while it is measured.
    ///
    /// The bug this guards is a 32-bit one: `len as usize + 4` wrapped on the device target for
    /// a length near `u32::MAX` -- the release profile leaves overflow checks off -- so a buffer
    /// claiming ~4 GiB measured as a handful of bytes and every field after it was read from the
    /// wrong offset. A 64-bit host cannot wrap, and `Value::from_bytes` hides the difference
    /// because its outer `take` rejects the oversized length either way. So this asserts on
    /// `value_len`, where the bad measurement is visible on any pointer width.
    #[test]
    fn test_buffer_length_beyond_the_input_is_rejected() {
        // 0x02 = buffer, then a 4-byte big-endian length.
        for declared in [u32::MAX, u32::MAX - 3, 0xFFFF_FFFC, 64] {
            let mut bytes = std::vec![0x02u8];
            bytes.extend_from_slice(&declared.to_be_bytes());
            bytes.extend_from_slice(&[0xAA; 8]);

            assert!(
                Value::value_len::<10>(&bytes).is_err(),
                "measured a buffer declaring {} bytes with 8 available",
                declared
            );
            assert!(
                Value::from_bytes::<10>(&bytes).is_err(),
                "accepted a buffer declaring {} bytes with 8 available",
                declared
            );
        }

        // A buffer that really is there still parses, and measures to exactly its own extent:
        // 1-byte type + 4-byte length + 8 bytes of content.
        let mut bytes = std::vec![0x02u8];
        bytes.extend_from_slice(&8u32.to_be_bytes());
        bytes.extend_from_slice(&[0xAA; 8]);
        assert_eq!(Value::value_len::<10>(&bytes), Ok(13));
        let (_, value) = Value::from_bytes::<10>(&bytes).unwrap();
        assert!(matches!(value.value_id(), ValueId::Buffer));
        assert_eq!(value.0.len(), bytes.len());
    }

    #[test]
    fn test_tuple_value() {
        let encoded = "0c0000000201610000000000000000000000000000000001016303";
        let bytes = hex::decode(encoded).unwrap();
        let (_, value) = Value::from_bytes::<10>(&bytes).unwrap();
        assert!(matches!(value.value_id(), ValueId::Tuple));
        assert_eq!(bytes.len(), value.0.len());

        let encoded2 = "0c0000000d016100000000000000000000000000000000010162000000000000000000000000000000000101630000000000000000000000000000000001016400000000000000000000000000000000010165000000000000000000000000000000000101660000000000000000000000000000000001016700000000000000000000000000000000010168000000000000000000000000000000000101690000000000000000000000000000000001016a0000000000000000000000000000000001016b00000000000000000000000000000000010171000000000000000000000000000000000101760000000000000000000000000000000001";
        let bytes = hex::decode(encoded2).unwrap();
        let (_, value) = Value::from_bytes::<10>(&bytes).unwrap();
        assert!(matches!(value.value_id(), ValueId::Tuple));
        assert_eq!(bytes.len(), value.0.len());

        // Tuple containing 3 tuples inside
        let encoded3 = "0c0000000401610c00000002016100000000000000000000000000000000010162000000000000000000000000000000000101620c000000020161000000000000000000000000000000000101620301630c000000020161000000000000000000000000000000000101620301760000000000000000000000000000000001";
        let bytes = hex::decode(encoded3).unwrap();
        let (_, value) = Value::from_bytes::<10>(&bytes).unwrap();
        assert!(matches!(value.value_id(), ValueId::Tuple));
        assert_eq!(bytes.len(), value.0.len());
    }

    #[test]
    fn test_list_value() {
        // simple list with 3-ints
        let encoded = "0b00000003000000000000000000000000000000000100000000000000000000000000000000020000000000000000000000000000000003";
        let bytes = hex::decode(encoded).unwrap();
        let (_, value) = Value::from_bytes::<10>(&bytes).unwrap();
        assert!(matches!(value.value_id(), ValueId::List));
        assert_eq!(bytes.len(), value.0.len());

        let three_nested_list = "0b000000030b000000030000000000000000000000000000000001000000000000000000000000000000000200000000000000000000000000000000030b000000030000000000000000000000000000000001000000000000000000000000000000000200000000000000000000000000000000030b00000003000000000000000000000000000000000100000000000000000000000000000000020000000000000000000000000000000003";
        let bytes = hex::decode(three_nested_list).unwrap();
        let (_, value) = Value::from_bytes::<10>(&bytes).unwrap();
        assert!(matches!(value.value_id(), ValueId::List));
        assert_eq!(bytes.len(), value.0.len());

        // Four sibling lists, each only one level deep: wide but shallow. Depth is
        // measured per branch, so this stays within a depth-2 limit instead of its
        // four siblings adding up.
        let four_wide_lists = "0b000000040b000000030000000000000000000000000000000001000000000000000000000000000000000200000000000000000000000000000000030b000000030000000000000000000000000000000001000000000000000000000000000000000200000000000000000000000000000000030b000000030000000000000000000000000000000001000000000000000000000000000000000200000000000000000000000000000000030b00000003000000000000000000000000000000000100000000000000000000000000000000020000000000000000000000000000000003";
        let bytes = hex::decode(four_wide_lists).unwrap();
        Value::value_len::<2>(&bytes).expect("a wide but shallow list fits a depth-2 limit");

        // Three single-item lists nested one inside the next: genuinely three
        // levels deep, so a depth-2 limit refuses it.
        let deep_list = "0b000000010b000000010b000000010000000000000000000000000000000001";
        let bytes = hex::decode(deep_list).unwrap();
        Value::value_len::<2>(&bytes).unwrap_err();
    }

    #[test]
    fn test_optional_value() {
        // simple list with 3-Options
        let encoded =
            "0b000000030a000000000000000000000000000000000f090a000000000000000000000000000000000f";
        let bytes = hex::decode(encoded).unwrap();
        let (_, value) = Value::from_bytes::<10>(&bytes).unwrap();
        assert!(matches!(value.value_id(), ValueId::List));
        assert_eq!(bytes.len(), value.0.len());

        let three_depth = "0a0a0a0100000000000000000000000000000001";
        let bytes = hex::decode(three_depth).unwrap();
        let (_, value) = Value::from_bytes::<10>(&bytes).unwrap();
        assert!(matches!(value.value_id(), ValueId::OptionalSome));
        assert_eq!(bytes.len(), value.0.len());

        let five_depth = "0a0a0a0a0a0100000000000000000000000000000001";
        let bytes = hex::decode(five_depth).unwrap();
        // should fail, too depth value(4-recursion levels)
        Value::value_len::<3>(&bytes).unwrap_err();
    }

    #[test]
    fn test_buff_value() {
        // simple list with 3-Options
        let encoded = "020000001600deadbeef00080919558081fa240400010204080907";
        let bytes = hex::decode(encoded).unwrap();
        let (_, value) = Value::from_bytes::<10>(&bytes).unwrap();
        assert!(matches!(value.value_id(), ValueId::Buffer));
        assert_eq!(bytes.len(), value.0.len());
    }

    #[test]
    fn test_string_ascii() {
        // simple list with 3-Options
        let encoded = "0d0000006d31323334353637383930717766706261727374677a786364767a603c3637383930302d6a6c75793b6d6e656f6b682c2e2f6f6b682c2e2f3e3f7b7d7b7d5b5d5b5d313233343561727374677a78636476617172667374676e65696f613b7975657374726569616f697265736864727374677a78636476617172667374676e65696f613b7975657374726569616f697265736864";
        let bytes = hex::decode(encoded).unwrap();
        let (_, value) = Value::from_bytes::<10>(&bytes).unwrap();
        assert!(matches!(value.value_id(), ValueId::StringAscii));
    }

    #[test]
    fn test_string_utf8() {
        // simple list with 3-Options
        let encoded = "0e0000002d436f6e73696465722074686520656e636f64696e67206f6620746865206575726f207369676e2c20e282ac3a20";
        let bytes = hex::decode(encoded).unwrap();
        let (_, value) = Value::from_bytes::<10>(&bytes).unwrap();
        assert!(matches!(value.value_id(), ValueId::StringUtf8));
    }
}
