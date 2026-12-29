use anyhow::Result;
use cdsbx::Input;
use std::{collections::VecDeque, fs::File, io, os::windows::io::AsRawHandle};
use windows_sys::Win32::{
    System::Console::{
        GetConsoleMode, GetNumberOfConsoleInputEvents, ReadConsoleInputW, SetConsoleMode,
        ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT,
        ENABLE_VIRTUAL_TERMINAL_INPUT, ENABLE_WINDOW_INPUT, INPUT_RECORD, KEY_EVENT,
        WINDOW_BUFFER_SIZE_EVENT,
    },
    UI::Input::KeyboardAndMouse::VK_MENU,
};

pub(super) struct Terminal {
    input: File,
    original: u32,
    decoder: Decoder,
}

impl Terminal {
    pub(super) fn open() -> Result<Self> {
        let input = File::options().read(true).write(true).open("CONIN$")?;
        let mut original = 0;
        if unsafe { GetConsoleMode(input.as_raw_handle(), &mut original) } == 0 {
            return Err(io::Error::last_os_error().into());
        }
        // Let Windows encode navigation keys. Terminal replies have no virtual key
        // code, so a keyboard event parser can discard their leading ESC.
        let mode = (original & !(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_PROCESSED_INPUT))
            | ENABLE_VIRTUAL_TERMINAL_INPUT
            | ENABLE_WINDOW_INPUT;
        if unsafe { SetConsoleMode(input.as_raw_handle(), mode) } == 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(Self {
            input,
            original,
            decoder: Decoder::default(),
        })
    }

    pub(super) fn poll(&mut self) -> Result<Option<Input>> {
        if let Some(event) = self.decoder.pending.pop_front() {
            return Ok(Some(event));
        }
        let handle = self.input.as_raw_handle();
        let mut count = 0;
        if unsafe { GetNumberOfConsoleInputEvents(handle, &mut count) } == 0 {
            return Err(io::Error::last_os_error().into());
        }
        if count == 0 {
            return Ok(None);
        }
        let mut records = [INPUT_RECORD::default(); 64];
        if unsafe {
            ReadConsoleInputW(
                handle,
                records.as_mut_ptr(),
                records.len() as u32,
                &mut count,
            )
        } == 0
        {
            return Err(io::Error::last_os_error().into());
        }
        for record in &records[..count as usize] {
            self.decoder.push(record);
        }
        Ok(self.decoder.pending.pop_front())
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        if unsafe { SetConsoleMode(self.input.as_raw_handle(), self.original) } == 0 {
            eprintln!(
                "cdsbx: could not restore console mode: {}",
                io::Error::last_os_error()
            );
        }
    }
}

#[derive(Default)]
struct Decoder {
    pending: VecDeque<Input>,
    high: Option<u16>,
}

impl Decoder {
    fn push(&mut self, record: &INPUT_RECORD) {
        match u32::from(record.EventType) {
            WINDOW_BUFFER_SIZE_EVENT => {
                let size = unsafe { record.Event.WindowBufferSizeEvent.dwSize };
                self.pending
                    .push_back(Input::Resize(size.X as u16, size.Y as u16));
            }
            KEY_EVENT => {
                let key = unsafe { record.Event.KeyEvent };
                let unit = unsafe { key.uChar.UnicodeChar };
                // Alt codes deliver the character on Alt release.
                if unit == 0 || (key.bKeyDown == 0 && key.wVirtualKeyCode != VK_MENU) {
                    return;
                }
                for _ in 0..key.wRepeatCount {
                    self.character(unit);
                }
            }
            _ => {}
        }
    }

    fn character(&mut self, unit: u16) {
        if (0xd800..=0xdbff).contains(&unit) {
            if self.high.replace(unit).is_some() {
                self.append(char::REPLACEMENT_CHARACTER);
            }
            return;
        }
        let units = self.high.take().into_iter().chain([unit]);
        for ch in char::decode_utf16(units) {
            self.append(ch.unwrap_or(char::REPLACEMENT_CHARACTER));
        }
    }

    fn append(&mut self, ch: char) {
        // A paused guest recognizes Ctrl+C as a standalone cancellation.
        if let Some(Input::Keys(bytes)) = self.pending.back_mut() {
            if ch != '\x03' && bytes != &[3] && bytes.len() + ch.len_utf8() <= cdsbx_protocol::CHUNK
            {
                bytes.extend_from_slice(ch.encode_utf8(&mut [0; 4]).as_bytes());
                return;
            }
        }
        self.pending
            .push_back(Input::Keys(ch.to_string().into_bytes()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::Console::{
        COORD, INPUT_RECORD_0, KEY_EVENT_RECORD, KEY_EVENT_RECORD_0, WINDOW_BUFFER_SIZE_RECORD,
    };

    fn key(unit: u16) -> INPUT_RECORD {
        INPUT_RECORD {
            EventType: KEY_EVENT as u16,
            Event: INPUT_RECORD_0 {
                KeyEvent: KEY_EVENT_RECORD {
                    bKeyDown: 1,
                    wRepeatCount: 1,
                    uChar: KEY_EVENT_RECORD_0 { UnicodeChar: unit },
                    ..Default::default()
                },
            },
        }
    }

    #[test]
    fn preserves_cursor_reply_escape_and_literal_paste() {
        let mut decoder = Decoder::default();
        let text = "\x1b[29;14Rls\r[29;14R\x1b[D";
        for unit in text.encode_utf16() {
            decoder.push(&key(unit));
        }
        assert!(
            matches!(decoder.pending.pop_front(), Some(Input::Keys(b)) if b == text.as_bytes())
        );
        assert!(decoder.pending.is_empty());
    }

    #[test]
    fn preserves_event_order_and_standalone_interrupts_across_reads() {
        let mut decoder = Decoder::default();
        decoder.push(&key(0xd83d));
        assert!(decoder.pending.is_empty());
        decoder.push(&key(0xde00));
        decoder.push(&key(3));
        decoder.push(&key(13));
        decoder.push(&INPUT_RECORD {
            EventType: WINDOW_BUFFER_SIZE_EVENT as u16,
            Event: INPUT_RECORD_0 {
                WindowBufferSizeEvent: WINDOW_BUFFER_SIZE_RECORD {
                    dwSize: COORD { X: 91, Y: 34 },
                },
            },
        });
        decoder.push(&key(27));
        let mut events = decoder.pending.into_iter();
        assert!(matches!(events.next(), Some(Input::Keys(b)) if b == "\u{1f600}".as_bytes()));
        assert!(matches!(events.next(), Some(Input::Keys(b)) if b == [3]));
        assert!(matches!(events.next(), Some(Input::Keys(b)) if b == [13]));
        assert!(matches!(events.next(), Some(Input::Resize(91, 34))));
        assert!(matches!(events.next(), Some(Input::Keys(b)) if b == [27]));
        assert!(events.next().is_none());
    }
}
