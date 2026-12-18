//! Command palette matching: does what you typed match a command name?
//! GPUI-free so it can be unit tested on its own.

/// Score how well `query` matches `text` (higher is better), or None if it
/// doesn't match at all. Every word of the query must appear in the text
/// (case doesn't matter); words found at the start of a word in the text,
/// and earlier in the text, score higher.
pub fn score(query: &str, text: &str) -> Option<i32> {
    let text = text.to_lowercase();
    let mut total = 0;
    for word in query.to_lowercase().split_whitespace() {
        let at = text.find(word)?;
        let starts_word = at == 0 || !text.as_bytes()[at - 1].is_ascii_alphanumeric();
        total += if starts_word { 100 } else { 10 } - at.min(50) as i32;
    }
    Some(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matching() {
        assert!(score("", "Anything").is_some());
        assert!(score("fill", "Edit: Fill selection...").is_some());
        assert!(score("sel fill", "Edit: Fill selection...").is_some());
        assert!(score("crc", "Analysis: Checksums...").is_none());
        // Word starts beat matches in the middle of a word.
        assert!(score("save", "File: Save") > score("ave", "File: Save"));
        assert!(
            score("find", "Search: Find...")
                > score("find", "Search: Find again (reversed)").map(|s| s - 1)
        );
    }
}
