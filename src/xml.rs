//! A reader of the XML that target descriptions and the other `qXfer`
//! documents are written in: elements, attributes, text, comments,
//! processing instructions, a document type (an internal subset skipped
//! whole) and character data sections; the five predefined entities and
//! character references. It reads a document into a tree of [`Element`]s
//! and checks it is well formed enough to walk, not that it is valid.

use alloc::string::String;
use alloc::vec::Vec;

use crate::Malformed;

/// How deep elements may nest. GDB's documents need four; the limit keeps
/// a hostile document from nesting deep enough to exhaust the stack when
/// its tree is dropped.
const DEPTH: usize = 32;

/// An element: its name, attributes, child elements and text.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Element<'a> {
    pub(crate) name: &'a str,
    pub(crate) attributes: Vec<(&'a str, String)>,
    pub(crate) children: Vec<Element<'a>>,
    /// Its own text, not its children's, entities replaced.
    pub(crate) text: String,
}

impl<'a> Element<'a> {
    /// The root element of the document `xml`.
    pub(crate) fn parse(xml: &'a str) -> Result<Self, Malformed> {
        let mut open: Vec<Self> = Vec::new();
        let mut root = None;
        for event in Reader::new(xml) {
            let closed = match event? {
                Event::Start {
                    name,
                    attributes,
                    empty,
                } => {
                    if root.is_some() || open.len() == DEPTH {
                        return Err(Malformed("XML document"));
                    }
                    let element = Self {
                        name,
                        attributes,
                        children: Vec::new(),
                        text: String::new(),
                    };
                    if !empty {
                        open.push(element);
                        continue;
                    }
                    element
                }
                Event::End(name) => open
                    .pop()
                    .filter(|element| element.name == name)
                    .ok_or(Malformed("XML end tag"))?,
                Event::Text(text) => {
                    if let Some(element) = open.last_mut() {
                        element.text.push_str(&text);
                    }
                    continue;
                }
            };
            match open.last_mut() {
                Some(parent) => parent.children.push(closed),
                None => root = Some(closed),
            }
        }
        if !open.is_empty() {
            return Err(Malformed("XML end tag"));
        }
        root.ok_or(Malformed("XML document"))
    }

    /// The value of the attribute `name` (the first, if it is repeated).
    pub(crate) fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(attribute, _)| *attribute == name)
            .map(|(_, value)| value.as_str())
    }

    /// The value of the attribute `name`, which the element must have.
    pub(crate) fn required(&self, name: &str) -> Result<&str, Malformed> {
        self.attribute(name).ok_or(Malformed("XML attribute"))
    }

    /// The value of the attribute `name` as a number, if it is there.
    pub(crate) fn number(&self, name: &str) -> Result<Option<u64>, Malformed> {
        self.attribute(name).map(number).transpose()
    }

    /// The children named `name`.
    pub(crate) fn children<'s>(&'s self, name: &'s str) -> impl Iterator<Item = &'s Self> {
        self.children.iter().filter(move |child| child.name == name)
    }
}

/// `text` as a number the way GDB reads one in a document (C's `strtoul`
/// in base 0): hexadecimal after `0x`, octal after `0`, else decimal.
pub(crate) fn number(text: &str) -> Result<u64, Malformed> {
    let (digits, radix) =
        if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
            (hex, 16)
        } else if let Some(octal) = text.strip_prefix('0')
            && !octal.is_empty()
        {
            (octal, 8)
        } else {
            (text, 10)
        };
    if digits.starts_with('+') {
        return Err(Malformed("XML number"));
    }
    u64::from_str_radix(digits, radix).map_err(|_| Malformed("XML number"))
}

/// What the reader read next.
#[derive(Debug, PartialEq, Eq)]
enum Event<'a> {
    /// A start tag, or an empty element (`empty`).
    Start {
        name: &'a str,
        attributes: Vec<(&'a str, String)>,
        empty: bool,
    },
    /// An end tag.
    End(&'a str),
    /// Text, entities replaced.
    Text(String),
}

/// Reads a document an event at a time.
struct Reader<'a> {
    rest: &'a str,
}

impl<'a> Reader<'a> {
    fn new(xml: &'a str) -> Self {
        Self { rest: xml }
    }

    fn read(&mut self) -> Result<Option<Event<'a>>, Malformed> {
        loop {
            if self.rest.is_empty() {
                return Ok(None);
            }
            if let Some(after) = self.rest.strip_prefix("<!--") {
                self.rest = past(after, "-->")?;
            } else if let Some(after) = self.rest.strip_prefix("<?") {
                self.rest = past(after, "?>")?;
            } else if let Some(after) = self.rest.strip_prefix("<![CDATA[") {
                let (text, rest) = after.split_once("]]>").ok_or(Malformed("XML"))?;
                self.rest = rest;
                return Ok(Some(Event::Text(text.into())));
            } else if let Some(after) = self.rest.strip_prefix("<!") {
                // A document type: to its `>`, or past its internal subset.
                let close = after.find('>').ok_or(Malformed("XML"))?;
                self.rest = match after.find('[') {
                    Some(open) if open < close => past(after, "]>")?,
                    Some(_) | None => past(after, ">")?,
                };
            } else if let Some(after) = self.rest.strip_prefix("</") {
                let (tag, rest) = after.split_once('>').ok_or(Malformed("XML"))?;
                let (name, trailing) = name(tag.trim_start())?;
                if !trailing.trim().is_empty() {
                    return Err(Malformed("XML"));
                }
                self.rest = rest;
                return Ok(Some(Event::End(name)));
            } else if let Some(after) = self.rest.strip_prefix('<') {
                return self.start(after).map(Some);
            } else {
                let end = self.rest.find('<').unwrap_or(self.rest.len());
                let (text, rest) = self.rest.split_at(end);
                self.rest = rest;
                return decode(text).map(|text| Some(Event::Text(text)));
            }
        }
    }

    /// The start tag after its `<`.
    fn start(&mut self, after: &'a str) -> Result<Event<'a>, Malformed> {
        let (tag, mut rest) = name(after)?;
        let mut attributes = Vec::new();
        loop {
            rest = rest.trim_start();
            if let Some(after) = rest.strip_prefix("/>") {
                self.rest = after;
                return Ok(Event::Start {
                    name: tag,
                    attributes,
                    empty: true,
                });
            }
            if let Some(after) = rest.strip_prefix('>') {
                self.rest = after;
                return Ok(Event::Start {
                    name: tag,
                    attributes,
                    empty: false,
                });
            }
            let (attribute, after) = name(rest)?;
            let after = after
                .trim_start()
                .strip_prefix('=')
                .ok_or(Malformed("XML"))?
                .trim_start();
            let quote = after.chars().next().ok_or(Malformed("XML"))?;
            if quote != '"' && quote != '\'' {
                return Err(Malformed("XML"));
            }
            let (value, after) = after
                .get(1..)
                .and_then(|after| after.split_once(quote))
                .ok_or(Malformed("XML"))?;
            attributes.push((attribute, decode(value)?));
            rest = after;
        }
    }
}

impl<'a> Iterator for Reader<'a> {
    type Item = Result<Event<'a>, Malformed>;

    fn next(&mut self) -> Option<Self::Item> {
        let read = self.read();
        if read.is_err() {
            // Nothing after a mistake.
            self.rest = "";
        }
        read.transpose()
    }
}

/// What follows the first `end` in `text`.
fn past<'a>(text: &'a str, end: &str) -> Result<&'a str, Malformed> {
    text.split_once(end)
        .map(|(_, rest)| rest)
        .ok_or(Malformed("XML"))
}

fn is_name_char(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | ':')
}

/// A name at the start of `text`, and what follows it.
fn name(text: &str) -> Result<(&str, &str), Malformed> {
    let end = text.find(|c| !is_name_char(c)).unwrap_or(text.len());
    let (name, rest) = text.split_at(end);
    if name.is_empty() {
        return Err(Malformed("XML name"));
    }
    Ok((name, rest))
}

/// `text` with its entities and character references replaced.
fn decode(mut text: &str) -> Result<String, Malformed> {
    let mut out = String::with_capacity(text.len());
    while let Some((before, after)) = text.split_once('&') {
        out.push_str(before);
        let (entity, rest) = after.split_once(';').ok_or(Malformed("XML entity"))?;
        out.push(match entity {
            "lt" => '<',
            "gt" => '>',
            "amp" => '&',
            "quot" => '"',
            "apos" => '\'',
            _ => {
                let code = if let Some(hex) = entity.strip_prefix("#x") {
                    u32::from_str_radix(hex, 16)
                } else if let Some(decimal) = entity.strip_prefix('#') {
                    decimal.parse()
                } else {
                    return Err(Malformed("XML entity"));
                };
                code.ok()
                    .and_then(char::from_u32)
                    .ok_or(Malformed("XML entity"))?
            }
        });
        text = rest;
    }
    out.push_str(text);
    Ok(out)
}

/// Appends `text` to `out` with `&`, `<`, `>` and `"` replaced by their
/// entities: as text or as a value in double quotes.
pub(crate) fn escape(out: &mut String, text: &str) {
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(c),
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;
    use alloc::vec::Vec;

    use super::*;

    fn events(xml: &str) -> Result<Vec<Event<'_>>, Malformed> {
        Reader::new(xml).collect()
    }

    #[test]
    fn markup_that_is_not_elements_is_skipped() {
        let xml = "<?xml version=\"1.0\"?>\n<!DOCTYPE target SYSTEM \"gdb-target.dtd\" [ <!ENTITY a \"b\"> ]>\
                   <!-- a comment --><t a='1 &amp; 2' b = \"&#x41;&#66;\"><![CDATA[<x>]]>&lt;y&gt;</t >";
        assert_eq!(
            events(xml),
            Ok([
                Event::Text("\n".to_string()),
                Event::Start {
                    name: "t",
                    attributes: [("a", "1 & 2".to_string()), ("b", "AB".to_string())].into(),
                    empty: false,
                },
                Event::Text("<x>".to_string()),
                Event::Text("<y>".to_string()),
                Event::End("t"),
            ]
            .into())
        );
    }

    #[test]
    fn broken_markup_stops_the_reader() {
        for xml in [
            "<a b=1/>",
            "<a b=\"1/>",
            "<!-- open",
            "<a>&nbsp;</a>",
            "&#xd800;",
            "</a b>",
        ] {
            let all: Vec<_> = Reader::new(xml).collect();
            assert!(matches!(all.last(), Some(Err(_))), "{xml}");
        }
    }

    #[test]
    fn a_document_reads_as_a_tree_of_its_elements() {
        let root = Element::parse(
            "<?xml version=\"1.0\"?><a x=\"1\" x=\"2\">one<b/>two<b y=\"0x10\">in</b></a>\n",
        )
        .unwrap();
        assert_eq!((root.name, root.text.as_str()), ("a", "onetwo"));
        assert_eq!(root.attribute("x"), Some("1"));
        let texts: Vec<&str> = root.children("b").map(|b| b.text.as_str()).collect();
        assert_eq!(texts, ["", "in"]);
        assert_eq!(
            root.children.get(1).map(|b| b.number("y")),
            Some(Ok(Some(16)))
        );
        assert_eq!(root.number("absent"), Ok(None));
        assert!(root.required("absent").is_err());
        for xml in ["", "text", "<a>", "<a></b>", "<a/><b/>", "<a/></a>"] {
            assert!(Element::parse(xml).is_err(), "{xml}");
        }
        let deep = "<a>".repeat(DEPTH + 1);
        assert!(Element::parse(&deep).is_err());
    }

    #[test]
    fn numbers_read_as_c_reads_them_in_base_0() {
        for (text, value) in [
            ("0", Ok(0)),
            ("10", Ok(10)),
            ("0x1F", Ok(31)),
            ("0X1f", Ok(31)),
            ("010", Ok(8)),
        ] {
            assert_eq!(number(text), value, "{text}");
        }
        for text in [
            "",
            "0x",
            "08",
            "-1",
            "+1",
            "0x+1",
            "1 ",
            "18446744073709551616",
        ] {
            assert!(number(text).is_err(), "{text}");
        }
    }
}
