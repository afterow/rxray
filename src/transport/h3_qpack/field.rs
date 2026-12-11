use std::{
    borrow::Cow,
    fmt::{Display, Formatter},
};

/**
 * https://tools.ietf.org/html/rfc7541
 * 4.1.  Calculating Table Size
 */
pub const ESTIMATED_OVERHEAD_BYTES: usize = 32;

#[derive(Debug, PartialEq, Clone, Hash, Eq)]
pub struct HeaderField {
    pub name: Cow<'static, [u8]>,
    pub value: Cow<'static, [u8]>,
}

impl HeaderField {
    pub fn new<T, S>(name: T, value: S) -> HeaderField
    where
        T: Into<Vec<u8>>,
        S: Into<Vec<u8>>,
    {
        HeaderField {
            name: Cow::Owned(name.into()),
            value: Cow::Owned(value.into()),
        }
    }

    pub fn mem_size(&self) -> usize {
        self.name.len() + self.value.len() + ESTIMATED_OVERHEAD_BYTES
    }

    pub fn with_value<T>(&self, value: T) -> Self
    where
        T: Into<Vec<u8>>,
    {
        Self {
            name: self.name.clone(),
            value: Cow::Owned(value.into()),
        }
    }

    pub fn into_inner(self) -> (Cow<'static, [u8]>, Cow<'static, [u8]>) {
        (self.name, self.value)
    }
}

impl AsRef<HeaderField> for HeaderField {
    fn as_ref(&self) -> &Self {
        self
    }
}

impl Display for HeaderField {
    fn fmt(&self, f: &mut Formatter) -> Result<(), std::fmt::Error> {
        write!(
            f,
            "\"{}\": \"{}\"",
            String::from_utf8_lossy(&self.name),
            String::from_utf8_lossy(&self.value)
        )?;
        Ok(())
    }
}

impl From<HeaderField> for String {
    fn from(field: HeaderField) -> String {
        format!(
            "{}\t{}",
            String::from_utf8_lossy(&field.name),
            String::from_utf8_lossy(&field.value)
        )
    }
}

impl<N, V> From<(N, V)> for HeaderField
where
    N: AsRef<[u8]>,
    V: AsRef<[u8]>,
{
    fn from(header: (N, V)) -> Self {
        let (name, value) = header;
        Self {
            // FIXME: could avoid allocation if HeaderField had a lifetime
            name: Cow::Owned(Vec::from(name.as_ref())),
            value: Cow::Owned(Vec::from(value.as_ref())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::borrow::Cow;
    use std::collections::HashSet;

    #[test]
    fn new_owns_name_and_value() {
        let f = HeaderField::new(b"content-type".to_vec(), b"text/plain".to_vec());
        assert_eq!(f.name.as_ref(), b"content-type".as_slice());
        assert_eq!(f.value.as_ref(), b"text/plain".as_slice());
        assert!(matches!(f.name, Cow::Owned(_)));
        assert!(matches!(f.value, Cow::Owned(_)));
    }

    #[test]
    fn mem_size_includes_estimated_overhead() {
        // 2 + 3 + 32 = 37
        let f = HeaderField::new("ab", "cde");
        assert_eq!(f.mem_size(), 37);
        let empty = HeaderField::new("", "");
        assert_eq!(empty.mem_size(), ESTIMATED_OVERHEAD_BYTES);
        // 空值也按开销常量计，不额外加字节
        let one = HeaderField::new("a", "");
        assert_eq!(one.mem_size(), 1 + ESTIMATED_OVERHEAD_BYTES);
    }

    #[test]
    fn with_value_keeps_name_and_replaces_value() {
        let f = HeaderField::new("name", "old");
        let g = f.with_value("new-value");
        assert_eq!(g.name.as_ref(), b"name".as_slice());
        assert_eq!(g.value.as_ref(), b"new-value".as_slice());
        // 取 &self 克隆 name，原字段不受影响
        assert_eq!(f.value.as_ref(), b"old".as_slice());
        assert_eq!(f.name.as_ref(), b"name".as_slice());
    }

    #[test]
    fn into_inner_returns_cow_parts() {
        let f = HeaderField::new("n", "v");
        let (name, value) = f.into_inner();
        assert_eq!(name.as_ref(), b"n".as_slice());
        assert_eq!(value.as_ref(), b"v".as_slice());
    }

    #[test]
    fn display_uses_quoted_lossy_utf8() {
        let f = HeaderField::new("content-type", "text/plain");
        assert_eq!(format!("{f}"), "\"content-type\": \"text/plain\"");
    }

    #[test]
    fn display_lossy_for_invalid_utf8() {
        let f = HeaderField::new(b"n\xFF".to_vec(), b"v\xFE".to_vec());
        let s = format!("{f}");
        assert!(
            s.contains("n\u{FFFD}"),
            "非法 UTF-8 名称应替换为 U+FFFD: {s}"
        );
        assert!(s.contains("v\u{FFFD}"), "非法 UTF-8 值应替换为 U+FFFD: {s}");
    }

    #[test]
    fn into_string_is_tab_separated() {
        let f = HeaderField::new("host", "example.com");
        let s: String = f.into();
        assert_eq!(s, "host\texample.com");
    }

    #[test]
    fn from_tuple_supports_bytes_str_and_string() {
        let a: HeaderField = (b"k".as_slice(), b"v".as_slice()).into();
        assert_eq!(a.name.as_ref(), b"k".as_slice());
        assert_eq!(a.value.as_ref(), b"v".as_slice());

        let b: HeaderField = ("k2", "v2").into();
        assert_eq!(b.name.as_ref(), b"k2".as_slice());
        assert_eq!(b.value.as_ref(), b"v2".as_slice());

        let c: HeaderField = (String::from("k3"), String::from("v3")).into();
        assert_eq!(c.name.as_ref(), b"k3".as_slice());
        assert_eq!(c.value.as_ref(), b"v3".as_slice());
    }

    #[test]
    fn as_ref_eq_clone_and_hash() {
        let f = HeaderField::new("a", "b");
        let r: &HeaderField = f.as_ref();
        assert_eq!(r, &f);

        let g = f.clone();
        assert_eq!(f, g);

        let mut set = HashSet::new();
        set.insert(f.clone());
        assert!(set.contains(&g));
        // 不同值不相等
        let other = HeaderField::new("a", "c");
        assert_ne!(f, other);
        assert!(!set.contains(&other));
    }

    #[test]
    fn borrowed_cow_literal_round_trips() {
        // 结构体字段 pub，可直接构造 Borrowed Cow（new/From 只产 Owned）
        let f = HeaderField {
            name: Cow::Borrowed(b"n"),
            value: Cow::Borrowed(b"v"),
        };
        assert_eq!(f.mem_size(), 34);
        let (name, value) = f.into_inner();
        assert!(matches!(name, Cow::Borrowed(_)));
        assert!(matches!(value, Cow::Borrowed(_)));
    }
}
