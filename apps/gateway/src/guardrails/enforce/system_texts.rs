//! System texts read joined for inspection (`chat_inspection`).
use super::*;

/// The system texts of a request, read joined: each run of consecutive
/// system messages, and every system text in order when a turn stood between
/// two of them. Bedrock sends a later system message right after the leading
/// one (appended to its system prompt).
#[derive(Default)]
pub(super) struct SystemTexts<'a> {
    run: Vec<&'a str>,
    every: Vec<&'a str>,
    after_turn: bool,
    split: bool,
}
impl<'a> SystemTexts<'a> {
    pub(super) fn push(&mut self, text: &'a str) {
        self.run.push(text);
        self.every.push(text);
    }
    /// After each message: a non-system turn ends the run.
    pub(super) fn message(&mut self, system: bool, has_content: bool, input: &mut Inspection<'a>) {
        if system {
            self.split |= self.after_turn && has_content;
        } else {
            self.after_turn |= !self.every.is_empty();
            join(input, &mut self.run, Part::System);
        }
    }
    pub(super) fn finish(mut self, input: &mut Inspection<'a>) {
        join(input, &mut self.run, Part::System);
        if self.split {
            join(input, &mut self.every, Part::System);
        }
    }
}
