//! Find out what a file really is. The sender's word counts for nothing: the type comes from the
//! contents, and only types on a short list are accepted.

use rustwa_provider::MediaKind;

/// Pixels of an image after decoding. A small file can claim to be enormous and exhaust the
/// memory of whoever opens it.
const MAX_PIXELS: u64 = 50_000_000;
const MAX_SIDE: u32 = 16_384;
const MAX_NAME_CHARS: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Detected {
    pub kind: MediaKind,
    pub mime_type: &'static str,
    /// Width and height of an image.
    pub size: Option<(u32, u32)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Not on the list, or damaged.
    UnsupportedType,
    TooManyPixels,
}

const DOCX: &str = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
const XLSX: &str = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";
const PPTX: &str = "application/vnd.openxmlformats-officedocument.presentationml.presentation";

/// Endings that fit a type, the usual one first.
fn endings(mime_type: &str) -> &'static [&'static str] {
    match mime_type {
        "image/jpeg" => &["jpg", "jpeg"],
        "image/png" => &["png"],
        "image/webp" => &["webp"],
        "video/mp4" => &["mp4", "m4v"],
        "video/3gpp" => &["3gp", "3gpp"],
        "audio/mp4" => &["m4a", "mp4"],
        "audio/ogg" => &["ogg", "opus", "oga"],
        "audio/mpeg" => &["mp3"],
        "audio/aac" => &["aac"],
        "audio/amr" => &["amr"],
        "application/pdf" => &["pdf"],
        DOCX => &["docx"],
        XLSX => &["xlsx"],
        PPTX => &["pptx"],
        "text/csv" => &["csv"],
        _ => &["txt"],
    }
}

pub fn detect(data: &[u8]) -> Result<Detected, Refusal> {
    let found = |kind, mime_type| {
        Ok(Detected {
            kind,
            mime_type,
            size: None,
        })
    };
    let image = |mime_type, size: Option<(u32, u32)>| {
        let (width, height) = size.ok_or(Refusal::UnsupportedType)?;
        if width == 0 || height == 0 {
            return Err(Refusal::UnsupportedType);
        }
        if width > MAX_SIDE
            || height > MAX_SIDE
            || u64::from(width) * u64::from(height) > MAX_PIXELS
        {
            return Err(Refusal::TooManyPixels);
        }
        Ok(Detected {
            kind: MediaKind::Image,
            mime_type,
            size,
        })
    };
    if data.starts_with(b"\xff\xd8\xff") {
        return image("image/jpeg", jpeg_size(data));
    }
    if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        return image("image/png", png_size(data));
    }
    if data.starts_with(b"RIFF") && data.get(8..12) == Some(b"WEBP") {
        return image("image/webp", webp_size(data));
    }
    if data.get(4..8) == Some(b"ftyp") {
        return match data.get(8..12) {
            Some(b"M4A " | b"M4B ") => found(MediaKind::Audio, "audio/mp4"),
            Some([b'3', b'g', b'p', _]) => found(MediaKind::Video, "video/3gpp"),
            Some(
                b"isom" | b"iso2" | b"iso4" | b"iso5" | b"iso6" | b"mp41" | b"mp42" | b"avc1"
                | b"M4V " | b"MSNV" | b"dash",
            ) => found(MediaKind::Video, "video/mp4"),
            _ => Err(Refusal::UnsupportedType),
        };
    }
    if data.starts_with(b"OggS") {
        return if data.get(28..36) == Some(b"OpusHead") {
            found(MediaKind::Audio, "audio/ogg")
        } else {
            Err(Refusal::UnsupportedType)
        };
    }
    if data.starts_with(b"#!AMR\n") {
        return found(MediaKind::Audio, "audio/amr");
    }
    if data.starts_with(b"ID3") {
        return found(MediaKind::Audio, "audio/mpeg");
    }
    if let [0xff, second, ..] = data {
        // Sync word and layer: 0 for AAC in ADTS, layer III for MP3.
        if second & 0xf6 == 0xf0 {
            return found(MediaKind::Audio, "audio/aac");
        }
        if second & 0xe6 == 0xe2 {
            return found(MediaKind::Audio, "audio/mpeg");
        }
    }
    if data.starts_with(b"%PDF-") {
        return found(MediaKind::Document, "application/pdf");
    }
    if data.starts_with(b"PK\x03\x04") {
        return match office_type(data) {
            Some(mime_type) => found(MediaKind::Document, mime_type),
            None => Err(Refusal::UnsupportedType),
        };
    }
    if is_text(data) {
        return found(MediaKind::Document, "text/plain");
    }
    Err(Refusal::UnsupportedType)
}

/// Whether the type stated by the sender fits. No statement fits everything. Returns the type to
/// store: only for text does the statement add something.
pub fn reconcile(detected: Detected, declared: Option<&str>) -> Option<Detected> {
    let declared = declared
        .and_then(|d| d.split(';').next())
        .map(|d| d.trim().to_ascii_lowercase())
        .filter(|d| !d.is_empty() && d != "application/octet-stream");
    let Some(declared) = declared else {
        return Some(detected);
    };
    if detected.mime_type == "text/plain" && declared == "text/csv" {
        return Some(Detected {
            mime_type: "text/csv",
            ..detected
        });
    }
    let same = match declared.as_str() {
        "image/jpg" => "image/jpeg",
        "audio/mp3" => "audio/mpeg",
        "audio/opus" => "audio/ogg",
        "audio/m4a" | "audio/x-m4a" => "audio/mp4",
        // Recorders use one container for both.
        "audio/mp4" if detected.mime_type == "video/mp4" => {
            return Some(Detected {
                kind: MediaKind::Audio,
                mime_type: "audio/mp4",
                size: None,
            });
        }
        other => other,
    } == detected.mime_type;
    same.then_some(detected)
}

/// A name that is safe to show and to save under: no path, no invisible characters that disguise
/// it, and an ending that fits the contents.
pub fn clean_name(raw: &str, mime_type: &str) -> Option<String> {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or_default();
    let mut name: String = base
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                    | '\u{2066}'..='\u{2069}' | '\u{feff}' | '"' | '<' | '>' | ':' | '|' | '?' | '*')
        })
        .collect();
    name = name.trim().trim_matches('.').trim().to_owned();
    if name.is_empty() {
        return None;
    }
    let endings = endings(mime_type);
    let ending = name
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .filter(|e| endings.contains(&e.as_str()));
    let (stem, ending) = match ending {
        Some(e) => (name[..name.len() - e.len() - 1].to_owned(), e),
        None => (name, endings[0].to_owned()),
    };
    let stem: String = stem
        .chars()
        .take(MAX_NAME_CHARS - ending.len() - 1)
        .collect();
    Some(format!("{stem}.{ending}"))
}

/// Name for a file that has none.
pub fn default_name(mime_type: &str) -> String {
    format!("file.{}", endings(mime_type)[0])
}

fn be16(data: &[u8], at: usize) -> Option<u32> {
    let bytes = data.get(at..at.checked_add(2)?)?;
    Some(u32::from(bytes[0]) << 8 | u32::from(bytes[1]))
}

fn le(data: &[u8], at: usize, len: usize) -> Option<u32> {
    let bytes = data.get(at..at.checked_add(len)?)?;
    Some(
        bytes
            .iter()
            .rev()
            .fold(0, |value, b| value << 8 | u32::from(*b)),
    )
}

fn png_size(data: &[u8]) -> Option<(u32, u32)> {
    if data.get(12..16)? != b"IHDR" {
        return None;
    }
    let side = |at| Some(be16(data, at)? << 16 | be16(data, at + 2)?);
    Some((side(16)?, side(20)?))
}

/// Walk the segments up to the first frame header.
fn jpeg_size(data: &[u8]) -> Option<(u32, u32)> {
    let mut at = 2;
    loop {
        if *data.get(at)? != 0xff {
            return None;
        }
        let marker = *data.get(at + 1)?;
        match marker {
            // Fill byte.
            0xff => at += 1,
            // Without a length.
            0x01 | 0xd0..=0xd7 => at += 2,
            0xc0..=0xc3 | 0xc5..=0xc7 | 0xc9..=0xcb | 0xcd..=0xcf => {
                return Some((be16(data, at + 7)?, be16(data, at + 5)?));
            }
            // The image starts or ends without a frame header.
            0xd8..=0xda => return None,
            _ => {
                let length = be16(data, at + 2)?;
                if length < 2 {
                    return None;
                }
                at = at.checked_add(2 + length as usize)?;
            }
        }
    }
}

fn webp_size(data: &[u8]) -> Option<(u32, u32)> {
    match data.get(12..16)? {
        b"VP8 " => {
            if data.get(23..26)? != b"\x9d\x01\x2a" {
                return None;
            }
            Some((le(data, 26, 2)? & 0x3fff, le(data, 28, 2)? & 0x3fff))
        }
        b"VP8L" => {
            if *data.get(20)? != 0x2f {
                return None;
            }
            let bits = le(data, 21, 4)?;
            Some(((bits & 0x3fff) + 1, (bits >> 14 & 0x3fff) + 1))
        }
        b"VP8X" => Some((le(data, 24, 3)? + 1, le(data, 27, 3)? + 1)),
        _ => None,
    }
}

fn contains(data: &[u8], needle: &[u8]) -> bool {
    data.windows(needle.len()).any(|w| w == needle)
}

/// Office documents are ZIP archives, and file names in them are not compressed. Other archives,
/// and documents with macros, are refused.
fn office_type(data: &[u8]) -> Option<&'static str> {
    if !contains(data, b"[Content_Types].xml") || contains(data, b"vbaProject") {
        return None;
    }
    [
        (&b"word/document.xml"[..], DOCX),
        (b"xl/workbook.xml", XLSX),
        (b"ppt/presentation.xml", PPTX),
    ]
    .into_iter()
    .find(|(name, _)| contains(data, name))
    .map(|(_, mime_type)| mime_type)
}

fn is_text(data: &[u8]) -> bool {
    !data.is_empty()
        && std::str::from_utf8(data).is_ok_and(|text| {
            text.bytes()
                .all(|b| b >= 0x20 && b != 0x7f || matches!(b, b'\t' | b'\n' | b'\r'))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn png(width: u32, height: u32) -> Vec<u8> {
        let mut data = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR".to_vec();
        data.extend(width.to_be_bytes());
        data.extend(height.to_be_bytes());
        data
    }

    fn jpeg(width: u16, height: u16) -> Vec<u8> {
        // An APP0 segment that contains what looks like a frame header comes first.
        let mut data = b"\xff\xd8\xff\xe0\x00\x06\xff\xc0\x00\x00\xff\xff\xc2\x00\x11\x08".to_vec();
        data.extend(height.to_be_bytes());
        data.extend(width.to_be_bytes());
        data
    }

    fn webp(chunk: &[u8]) -> Vec<u8> {
        [b"RIFF\0\0\0\0WEBP", chunk].concat()
    }

    #[test]
    fn types_come_from_the_contents() {
        for (data, expected) in [
            (png(2, 3), "image/png"),
            (jpeg(4, 5), "image/jpeg"),
            (b"\0\0\0\x18ftypmp42".to_vec(), "video/mp4"),
            (b"\0\0\0\x18ftyp3gp5".to_vec(), "video/3gpp"),
            (b"\0\0\0\x18ftypM4A ".to_vec(), "audio/mp4"),
            ([&b"OggS"[..], &[0; 24], b"OpusHead"].concat(), "audio/ogg"),
            (b"ID3\x04".to_vec(), "audio/mpeg"),
            (b"\xff\xfb\x90\x00".to_vec(), "audio/mpeg"),
            (b"\xff\xf1\x50\x80".to_vec(), "audio/aac"),
            (b"#!AMR\n\0".to_vec(), "audio/amr"),
            (b"%PDF-1.7".to_vec(), "application/pdf"),
            (
                b"PK\x03\x04[Content_Types].xml..xl/workbook.xml".to_vec(),
                XLSX,
            ),
            ("nama;kota\nAni;Jakarta é\n".into(), "text/plain"),
        ] {
            assert_eq!(detect(&data).unwrap().mime_type, expected);
        }
        for bad in [
            &b""[..],
            b"MZ\x90\0",
            b"\x7fELF",
            b"PK\x03\x04evil.exe",
            b"PK\x03\x04[Content_Types].xml word/document.xml word/vbaProject.bin",
            b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
            b"GIF89a\x01\0\x01\0\x80",
            b"\0\0\0\x18ftypheic",
            b"OggS",
            b"\x89PNG\r\n\x1a\n",
            b"a\0b",
        ] {
            assert_eq!(detect(bad), Err(Refusal::UnsupportedType), "{bad:?}");
        }
    }

    #[test]
    fn image_sizes_are_read_and_limited() {
        assert_eq!(detect(&png(2, 3)).unwrap().size, Some((2, 3)));
        assert_eq!(detect(&jpeg(4, 5)).unwrap().size, Some((4, 5)));
        let lossy = webp(b"VP8 \0\0\0\0\0\0\0\x9d\x01\x2a\x06\x00\x07\x00");
        assert_eq!(detect(&lossy).unwrap().size, Some((6, 7)));
        let bits = (9u32 | 10 << 14).to_le_bytes();
        let lossless = webp(&[&b"VP8L\0\0\0\0\x2f"[..], &bits].concat());
        assert_eq!(detect(&lossless).unwrap().size, Some((10, 11)));
        let extended = webp(b"VP8X\0\0\0\0\0\0\0\0\x0b\0\0\x0c\0\0");
        assert_eq!(detect(&extended).unwrap().size, Some((12, 13)));

        for bomb in [png(16_000, 16_000), png(u32::MAX, 1), png(20_000, 1)] {
            assert_eq!(detect(&bomb), Err(Refusal::TooManyPixels));
        }
        assert_eq!(detect(&png(0, 5)), Err(Refusal::UnsupportedType));
    }

    #[test]
    fn damaged_headers_never_panic() {
        let whole = [
            png(2, 3),
            jpeg(4, 5),
            webp(b"VP8 \0\0\0\0\0\0\0\x9d\x01\x2a\x06\x00\x07\x00"),
            webp(b"VP8X\0\0\0\0\0\0\0\0\x0b\0\0\x0c\0\0"),
            b"\xff\xd8\xff\xe0\x00\x00".to_vec(),
            b"\xff\xd8\xff\xff\xff\xff".to_vec(),
        ];
        for data in whole {
            for end in 0..data.len() {
                let _ = detect(&data[..end]);
                let mut flipped = data.clone();
                flipped[end] ^= 0xff;
                let _ = detect(&flipped);
            }
        }
    }

    #[test]
    fn a_wrong_statement_is_noticed() {
        let image = detect(&png(1, 1)).unwrap();
        assert_eq!(reconcile(image, None), Some(image));
        assert_eq!(
            reconcile(image, Some("application/octet-stream")),
            Some(image)
        );
        assert_eq!(reconcile(image, Some("IMAGE/PNG; x=y")), Some(image));
        assert_eq!(reconcile(image, Some("image/jpeg")), None);
        let text = detect(b"a,b").unwrap();
        let csv = reconcile(text, Some("text/csv; charset=utf-8")).unwrap();
        assert_eq!(csv.mime_type, "text/csv");
        assert_eq!(reconcile(text, Some("text/html")), None);
    }

    #[test]
    fn names_are_harmless() {
        let pdf = |raw| clean_name(raw, "application/pdf");
        assert_eq!(pdf("Faktur Mei.PDF").as_deref(), Some("Faktur Mei.pdf"));
        assert_eq!(pdf("../../etc/passwd").as_deref(), Some("passwd.pdf"));
        assert_eq!(pdf("C:\\x\\run.exe").as_deref(), Some("run.exe.pdf"));
        assert_eq!(pdf("a\u{202e}fdp.\r\nexe").as_deref(), Some("afdp.exe.pdf"));
        assert_eq!(pdf(" ..  ").as_deref(), None);
        assert_eq!(pdf(".pdf").as_deref(), Some("pdf.pdf"));
        assert_eq!(pdf(&"é".repeat(500)).unwrap().chars().count(), 200);
    }
}
