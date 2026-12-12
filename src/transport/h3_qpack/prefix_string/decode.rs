// `bits_decode!` 宏体的 `$sym as u8` 会被 clippy 按调用点实参报 char_lit_as_u8，
// 建议位置落在宏定义上无法安全应用，本模块整体放行该 lint。
#![allow(clippy::char_lit_as_u8)]

use super::BitWindow;

#[derive(Debug, PartialEq)]
pub enum Error {
    MissingBits(BitWindow),
    Unhandled(BitWindow, usize),
}

#[derive(Clone, Debug)]
enum DecodeValue {
    Partial(&'static HuffmanDecoder),
    Sym(u8),
}

#[derive(Clone, Debug)]
struct HuffmanDecoder {
    lookup: u32,
    table: &'static [DecodeValue],
}

impl HuffmanDecoder {
    fn check_eof(&self, bit_pos: &mut BitWindow, input: &[u8]) -> Result<Option<u32>, Error> {
        use std::cmp::Ordering;
        match ((bit_pos.byte + 1) as usize).cmp(&input.len()) {
            // 位置越界
            Ordering::Greater => {
                return Ok(None);
            }
            // 位置落在最后一个字节
            Ordering::Equal => {
                let side = bit_pos.opposite_bit_window();

                let rest = match read_bits(input, side.byte, side.bit, side.count) {
                    Ok(x) => x,
                    Err(()) => {
                        return Err(Error::MissingBits(side));
                    }
                };

                let eof_filler = ((2u16 << (side.count - 1)) - 1) as u8;
                if rest & eof_filler == eof_filler {
                    return Ok(None);
                }
            }
            Ordering::Less => {}
        }
        Err(Error::MissingBits(bit_pos.clone()))
    }

    fn fetch_value(&self, bit_pos: &mut BitWindow, input: &[u8]) -> Result<Option<u32>, Error> {
        match read_bits(input, bit_pos.byte, bit_pos.bit, bit_pos.count) {
            Ok(value) => Ok(Some(value as u32)),
            Err(()) => self.check_eof(bit_pos, input),
        }
    }

    fn decode_next(&self, bit_pos: &mut BitWindow, input: &[u8]) -> Result<Option<u8>, Error> {
        bit_pos.forwards(self.lookup);

        let value = match self.fetch_value(bit_pos, input) {
            Ok(Some(value)) => value as usize,
            Ok(None) => return Ok(None),
            Err(err) => return Err(err),
        };

        let at_value = match (self.table).get(value) {
            Some(x) => x,
            None => return Err(Error::Unhandled(bit_pos.clone(), value)),
        };

        match at_value {
            DecodeValue::Sym(x) => Ok(Some(*x)),
            DecodeValue::Partial(d) => d.decode_next(bit_pos, input),
        }
    }
}

/// 从 `src` 切片指定位置读取 `len` 个比特
///
/// 一次最多读 8 个比特。`bit_offset` 可能大于 8。
fn read_bits(src: &[u8], mut byte_offset: u32, mut bit_offset: u32, len: u32) -> Result<u8, ()> {
    if len == 0 || len > 8 || src.len() as u32 * 8 < (byte_offset * 8) + bit_offset + len {
        return Err(());
    }

    // 处理 `bit_offset` > 8 的情况
    byte_offset += bit_offset / 8;
    bit_offset -= (bit_offset / 8) * 8;

    Ok(if bit_offset + len <= 8 {
        // 从单个字节里读出所有比特
        (src[byte_offset as usize] << bit_offset) >> (8 - len)
    } else {
        // 比特范围跨两个字节
        let mut result = (src[byte_offset as usize] as u16) << 8;
        result |= src[byte_offset as usize + 1] as u16;
        ((result << bit_offset) >> (16 - len)) as u8
    })
}

macro_rules! bits_decode {
    // 通用写法
    (
        lookup: $count:expr, [
        $($sym:expr,)*
        $(=> $sub:ident,)* ]
    ) => {
        HuffmanDecoder {
            lookup: $count,
            table: &[
                $( DecodeValue::Sym($sym as u8), )*
                $( DecodeValue::Partial(&$sub), )*
            ]
        }
    };
    // 2 位终结
    ( $first:expr, $second:expr ) => {
        HuffmanDecoder {
            lookup: 1,
            table: &[
                DecodeValue::Sym($first as u8),
                DecodeValue::Sym($second as u8),
            ]
        }
    };
    // 4 位终结
    ( $first:expr, $second:expr, $third:expr, $fourth:expr ) => {
        HuffmanDecoder {
            lookup: 2,
            table: &[
                DecodeValue::Sym($first as u8),
                DecodeValue::Sym($second as u8),
                DecodeValue::Sym($third as u8),
                DecodeValue::Sym($fourth as u8),
            ]
        }
    };
    // 2 位终结部分
    ( $first:expr, => $second:ident ) => {
        HuffmanDecoder {
            lookup: 1,
            table: &[
                DecodeValue::Sym($first as u8),
                DecodeValue::Partial(&$second),
            ]
        }
    };
    // 2 位部分
    ( => $first:ident, => $second:ident ) => {
        HuffmanDecoder {
            lookup: 1,
            table: &[
                DecodeValue::Partial(&$first),
                DecodeValue::Partial(&$second),
            ]
        }
    };
    // 4 位部分
    ( => $first:ident, => $second:ident,
      => $third:ident, => $fourth:ident ) => {
        HuffmanDecoder {
            lookup: 2,
            table: &[
                DecodeValue::Partial(&$first),
                DecodeValue::Partial(&$second),
                DecodeValue::Partial(&$third),
                DecodeValue::Partial(&$fourth),
            ]
        }
    };
    [ $( $name:ident => ( $($value:tt)* ), )* ] => {
        $( const $name: HuffmanDecoder = bits_decode!( $( $value )* ); )*
    };
}

#[rustfmt::skip]
bits_decode![
    HPACK_STRING => (
        lookup: 5, [ '0', '1', '2', 'a', 'c', 'e', 'i', 'o', 's', 't',
        => END0_01010, => END0_01011, => END0_01100, => END0_01101,
        => END0_01110, => END0_01111, => END0_10000, => END0_10001,
        => END0_10010, => END0_10011, => END0_10100, => END0_10101,
        => END0_10110, => END0_10111, => END0_11000, => END0_11001,
        => END0_11010, => END0_11011, => END0_11100, => END0_11101,
        => END0_11110, => END0_11111,
        ]),
    END0_01010 => ( 32, '%'),
    END0_01011 => ('-', '.'),
    END0_01100 => ('/', '3'),
    END0_01101 => ('4', '5'),
    END0_01110 => ('6', '7'),
    END0_01111 => ('8', '9'),
    END0_10000 => ('=', 'A'),
    END0_10001 => ('_', 'b'),
    END0_10010 => ('d', 'f'),
    END0_10011 => ('g', 'h'),
    END0_10100 => ('l', 'm'),
    END0_10101 => ('n', 'p'),
    END0_10110 => ('r', 'u'),
    END0_10111 => (':', 'B', 'C', 'D'),
    END0_11000 => ('E', 'F', 'G', 'H'),
    END0_11001 => ('I', 'J', 'K', 'L'),
    END0_11010 => ('M', 'N', 'O', 'P'),
    END0_11011 => ('Q', 'R', 'S', 'T'),
    END0_11100 => ('U', 'V', 'W', 'Y'),
    END0_11101 => ('j', 'k', 'q', 'v'),
    END0_11110 => ('w', 'x', 'y', 'z'),
    END0_11111 => (=> END5_00, => END5_01, => END5_10, => END5_11),
    END5_00 => ('&', '*'),
    END5_01 => (',', 59),
    END5_10 => ('X', 'Z'),
    END5_11 => (=> END7_0, => END7_1),
    END7_0 => ('!', '"', '(', ')'),
    END7_1 => (=> END8_0, => END8_1),
    END8_0 => ('?', => END9A_1),
    END9A_1 => ('\'', '+'),
    END8_1 => (lookup: 2, ['|', => END9B_01, => END9B_10, => END9B_11,]),
    END9B_01 => ('#', '>'),
    END9B_10 => (0, '$', '@', '['),
    END9B_11 => (lookup: 2, [']', '~', => END13_10, => END13_11,]),
    END13_10 => ('^', '}'),
    END13_11 => (=> END14_0, => END14_1),
    END14_0 => ('<', '`'),
    END14_1 => ('{', => END15_1),
    END15_1 =>
    (lookup: 4, [ '\\', 195, 208, => END19_0011,
     => END19_0100, => END19_0101, => END19_0110, => END19_0111,
     => END19_1000, => END19_1001, => END19_1010, => END19_1011,
     => END19_1100, => END19_1101, => END19_1110, => END19_1111,
    ]),
    END19_0011 => (128, 130),
    END19_0100 => (131, 162),
    END19_0101 => (184, 194),
    END19_0110 => (224, 226),
    END19_0111 => (153, 161, 167, 172),
    END19_1000 => (176, 177, 179, 209),
    END19_1001 => (216, 217, 227, 229),
    END19_1010 => (lookup: 2, [230, => END19_1010_01, => END19_1010_10,
                   => END19_1010_11,]),
    END19_1010_01 => (129, 132),
    END19_1010_10 => (133, 134),
    END19_1010_11 => (136, 146),
    END19_1011 => (lookup: 3, [154, 156, 160, 163, 164, 169, 170, 173,]),
    END19_1100 => (lookup: 3, [178, 181, 185, 186, 187, 189, 190, 196,]),
    END19_1101 => (lookup: 3, [198, 228, 232, 233,
                   => END23A_100, => END23A_101,
                   => END23A_110, => END23A_111,]),
    END23A_100 => (  1, 135),
    END23A_101 => (137, 138),
    END23A_110 => (139, 140),
    END23A_111 => (141, 143),
    END19_1110 => (lookup: 4, [147, 149, 150, 151, 152, 155, 157, 158,
                   165, 166, 168, 174, 175, 180, 182, 183,]),
    END19_1111 => (lookup: 4, [188, 191, 197, 231, 239,
                   => END23B_0101, => END23B_0110, => END23B_0111,
                   => END23B_1000, => END23B_1001, => END23B_1010,
                   => END23B_1011, => END23B_1100, => END23B_1101,
                   => END23B_1110, => END23B_1111,]),
    END23B_0101 => (  9, 142),
    END23B_0110 => (144, 145),
    END23B_0111 => (148, 159),
    END23B_1000 => (171, 206),
    END23B_1001 => (215, 225),
    END23B_1010 => (236, 237),
    END23B_1011 => (199, 207, 234, 235),
    END23B_1100 => (lookup: 3, [192, 193, 200, 201, 202, 205, 210, 213,]),
    END23B_1101 => (lookup: 3, [218, 219, 238, 240, 242, 243, 255,
                    => END27A_111,]),
    END27A_111 => (203, 204),
    END23B_1110 => (lookup: 4, [211, 212, 214, 221, 222, 223, 241, 244,
                    245, 246, 247, 248, 250, 251, 252, 253,]),
    END23B_1111 => (lookup: 4, [ 254, => END27B_0001, => END27B_0010,
                    => END27B_0011, => END27B_0100, => END27B_0101,
                    => END27B_0110, => END27B_0111, => END27B_1000,
                    => END27B_1001, => END27B_1010, => END27B_1011,
                    => END27B_1100, => END27B_1101, => END27B_1110,
                    => END27B_1111,]),
    END27B_0001 => (2, 3),
    END27B_0010 => (4, 5),
    END27B_0011 => (6, 7),
    END27B_0100 => (8, 11),
    END27B_0101 => (12, 14),
    END27B_0110 => (15, 16),
    END27B_0111 => (17, 18),
    END27B_1000 => (19, 20),
    END27B_1001 => (21, 23),
    END27B_1010 => (24, 25),
    END27B_1011 => (26, 27),
    END27B_1100 => (28, 29),
    END27B_1101 => (30, 31),
    END27B_1110 => (127, 220),
    END27B_1111 => (lookup: 1, [249, => END31_1,]),
    END31_1 => (lookup: 2, [10, 13, 22, => EOF,]),
    EOF => (lookup: 8, []),
    ];

pub struct DecodeIter<'a> {
    bit_pos: BitWindow,
    content: &'a Vec<u8>,
    /// 最后一个解出来的符号结束处的绝对位偏移。
    last_symbol_end: usize,
}

impl<'a> Iterator for DecodeIter<'a> {
    type Item = Result<u8, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        match HPACK_STRING.decode_next(&mut self.bit_pos, self.content) {
            Ok(Some(x)) => {
                // 读完一段后 `bit_pos` 停在「本段起点」，末尾还要加上本段位宽。
                self.last_symbol_end = self.bit_pos.byte as usize * 8
                    + self.bit_pos.bit as usize
                    + self.bit_pos.count as usize;
                Some(Ok(x))
            }
            Err(err) => Some(Err(err)),
            Ok(None) => {
                // 读到末尾但解不出符号时，剩下那些「全 1 的位」只允许是填充，
                // 且填充最多 7 位（RFC 7541 §5.2）。超过 7 位说明攒了一长串 1 ——
                // 那是 30 位 EOS 码的前缀，或者干脆是超长填充，两种都必须报错。
                let total = self.content.len() * 8;
                let reached = self.bit_pos.byte as usize * 8
                    + self.bit_pos.bit as usize
                    + self.bit_pos.count as usize;
                let trailing = reached.min(total).saturating_sub(self.last_symbol_end);
                if trailing > 7 {
                    return Some(Err(Error::MissingBits(self.bit_pos.clone())));
                }
                None
            }
        }
    }
}

pub trait HpackStringDecode {
    fn hpack_decode(&self) -> DecodeIter<'_>;
}

impl HpackStringDecode for Vec<u8> {
    fn hpack_decode(&self) -> DecodeIter<'_> {
        DecodeIter {
            bit_pos: BitWindow::new(),
            content: self,
            last_symbol_end: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collect_ok(bytes: &[u8]) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        for item in bytes.to_vec().hpack_decode() {
            out.push(item?);
        }
        Ok(out)
    }

    #[test]
    fn empty_input_yields_no_symbols() {
        let empty: Vec<u8> = Vec::new();
        let mut it = empty.hpack_decode();
        assert!(it.next().is_none());
    }

    #[test]
    fn decodes_multiple_symbols_until_end() {
        // RFC 7541 C.4.1 "no-cache" 的 Huffman 载荷。
        let payload = [0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf];
        assert_eq!(collect_ok(&payload).unwrap(), b"no-cache");
    }

    #[test]
    fn seven_bits_of_padding_is_allowed() {
        // "www.example.com" 的载荷 89 位 + 7 位填充 = 96 位，刚好是合法上界。
        let payload = [
            0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
        ];
        assert_eq!(collect_ok(&payload).unwrap(), b"www.example.com");
    }

    #[test]
    fn eight_bits_of_padding_is_rejected() {
        // 'a' 是 5 位码，后面再补整整 8 位 1：超出 7 位填充上限。
        let bytes = vec![0x1f, 0xff];
        let mut it = bytes.hpack_decode();
        assert_eq!(it.next().map(|r| r.unwrap()), Some(b'a'));
        match it.next() {
            Some(Err(Error::MissingBits(_))) => {}
            other => panic!("应报 MissingBits，实际 {other:?}"),
        }
    }

    #[test]
    fn eos_prefix_is_reported_as_error() {
        // 30 位全 1 即 EOS；30 个 1 落在 4 字节里。
        let bytes = vec![0xff, 0xff, 0xff, 0b1111_1100];
        let mut it = bytes.hpack_decode();
        assert!(matches!(it.next(), Some(Err(_))), "EOS 必须报错");
    }

    #[test]
    fn single_byte_roundtrips_through_iter() {
        use super::super::encode::HpackStringEncode;
        for b in 0..=255u8 {
            let encoded = vec![b].hpack_encode().unwrap();
            let out = collect_ok(&encoded).expect("编码结果必须能解回");
            assert_eq!(out, vec![b], "字节 {b} 往返不一致");
        }
    }
}

#[cfg(test)]
mod hpack_read_bits_gap_tests {
    use super::*;

    #[test]
    fn read_bits_single_byte_window() {
        let src = [0b1011_0011u8];
        // 高 4 位
        assert_eq!(read_bits(&src, 0, 0, 4), Ok(0b1011));
        // 整字节
        assert_eq!(read_bits(&src, 0, 0, 8), Ok(0b1011_0011));
        // 从 bit2 起取 4 位：位 2..5 = 1100
        assert_eq!(read_bits(&src, 0, 2, 4), Ok(0b1100));
        // 从 bit5 起取低 3 位：位 5..7 = 011
        assert_eq!(read_bits(&src, 0, 5, 3), Ok(0b011));
    }

    #[test]
    fn read_bits_crosses_byte_boundary() {
        let src = [0xAAu8, 0x55u8]; // 10101010 01010101
                                    // 从 bit2 起跨字节取 8 位 = 101010 01 = 0xA9
        assert_eq!(read_bits(&src, 0, 2, 8), Ok(0xA9));
        // 从 bit3 起取 6 位 = 01010 0 = 20
        assert_eq!(read_bits(&src, 0, 3, 6), Ok(20));
        // 从 bit4 起取 4 位仍在首字节内 = 0xA
        assert_eq!(read_bits(&src, 0, 4, 4), Ok(0x0A));
    }

    #[test]
    fn read_bits_normalizes_bit_offset_over_one_byte() {
        let src = [0x00u8, 0xB3u8];
        // 绝对位 10 落在第 2 字节 bit2，取 4 位 = 0xB3 的 bit2..5 = 1100
        assert_eq!(read_bits(&src, 0, 10, 4), Ok(0b1100));
        assert_eq!(read_bits(&src, 1, 2, 4), Ok(0b1100));
    }

    #[test]
    fn read_bits_rejects_invalid_ranges() {
        let src = [0xFFu8];
        assert_eq!(read_bits(&src, 0, 0, 0), Err(())); // len=0
        assert_eq!(read_bits(&src, 0, 0, 9), Err(())); // len>8
        assert_eq!(read_bits(&src, 0, 6, 4), Err(())); // 超出字节位宽
        assert_eq!(read_bits(&src, 1, 0, 1), Err(())); // byte 偏移越界
        assert_eq!(read_bits(&[], 0, 0, 1), Err(())); // 空切片
    }
}
