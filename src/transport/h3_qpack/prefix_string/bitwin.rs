#[derive(Debug, Default, PartialEq, Clone)]
pub struct BitWindow {
    pub byte: u32,
    pub bit: u32,
    pub count: u32,
}

impl BitWindow {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn forwards(&mut self, step: u32) {
        self.bit += self.count;

        self.byte += self.bit / 8;
        self.bit %= 8;

        self.count = step;
    }

    pub fn opposite_bit_window(&self) -> BitWindow {
        BitWindow {
            byte: self.byte,
            bit: self.bit,
            count: 8 - (self.bit % 8),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_is_zero_default() {
        let w = BitWindow::new();
        assert_eq!(w, BitWindow::default());
        assert_eq!((w.byte, w.bit, w.count), (0, 0, 0));
    }

    #[test]
    fn forwards_without_carry_keeps_bit() {
        // 初始 count=0，forwards(3)：bit += 0 仍为 0，count 置为 3。
        let mut w = BitWindow::new();
        w.forwards(3);
        assert_eq!((w.byte, w.bit, w.count), (0, 0, 3));
    }

    #[test]
    fn forwards_accumulates_and_carries_into_byte() {
        // 用旧 count 推进 bit：(0,0,5) --forwards(2)--> bit=5,count=2。
        let mut w = BitWindow {
            byte: 0,
            bit: 0,
            count: 5,
        };
        w.forwards(2);
        assert_eq!((w.byte, w.bit, w.count), (0, 5, 2));

        // bit=5 + 旧 count=2 = 7，不进位，count=4。
        w.forwards(4);
        assert_eq!((w.byte, w.bit, w.count), (0, 7, 4));

        // bit=7 + 旧 count=4 = 11：byte += 1，bit=3，count=1。
        w.forwards(1);
        assert_eq!((w.byte, w.bit, w.count), (1, 3, 1));
    }

    #[test]
    fn forwards_carries_across_multiple_bytes() {
        // bit=7 + 旧 count=8 = 15：byte += 1（15/8=1），bit=7，count=0。
        let mut w = BitWindow {
            byte: 1,
            bit: 7,
            count: 8,
        };
        w.forwards(0);
        assert_eq!((w.byte, w.bit, w.count), (2, 7, 0));
    }

    #[test]
    fn opposite_window_uses_remaining_bits() {
        let w = BitWindow {
            byte: 2,
            bit: 3,
            count: 5,
        };
        let opp = w.opposite_bit_window();
        assert_eq!((opp.byte, opp.bit, opp.count), (2, 3, 5));

        // bit=0 时剩余 8 位；bit=7 时剩余 1 位。
        assert_eq!(
            (BitWindow {
                byte: 0,
                bit: 0,
                count: 0
            }
            .opposite_bit_window()
            .count),
            8
        );
        assert_eq!(
            (BitWindow {
                byte: 0,
                bit: 7,
                count: 0
            }
            .opposite_bit_window()
            .count),
            1
        );
    }

    #[test]
    fn opposite_window_does_not_mutate_self() {
        let w = BitWindow {
            byte: 4,
            bit: 2,
            count: 9,
        };
        let before = w.clone();
        let _ = w.opposite_bit_window();
        assert_eq!(w, before);
    }
}
