//! Golden bytes (M4c): a missing file is written and fails, the same
//! encodings pass, and a difference fails, says which values differ, and
//! rewrites the file.

use std::path::{Path, PathBuf};

use warrant_testing::{Failure, GOLDEN_HEADER, golden};

/// A fresh directory for one test, under cargo's temporary directory for
/// integration tests. `golden` joins an absolute path to the package's
/// directory as the path itself.
fn dir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("golden")
        .join(name);
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn encode(value: &u32) -> Vec<u8> {
    match value {
        0 => Vec::new(),
        _ => value.to_le_bytes().to_vec(),
    }
}

#[test]
fn a_missing_file_is_written() {
    let file = dir("missing").join("nested/values.hex");
    let path = file.to_str().unwrap();
    let error = golden(path, &[1u32, 0, 0x0403_0201], encode).unwrap_err();
    assert_eq!(
        error.to_string(),
        format!(
            "golden bytes: `{path}` does not exist; it is written with the 3 encodings as they \
             are now: review them, and commit it"
        )
    );
    assert_eq!(
        std::fs::read_to_string(&file).unwrap(),
        format!("{GOLDEN_HEADER}\n0 01000000\n1 -\n2 01020304\n")
    );
    // Written, the same encodings pass and leave it as it is.
    assert_eq!(golden(path, &[1u32, 0, 0x0403_0201], encode), Ok(()));
    assert_eq!(golden(path, [1u32, 0, 0x0403_0201].iter(), encode), Ok(()));
}

#[test]
fn a_difference_fails_and_rewrites() {
    let file = dir("differs").join("values.hex");
    let path = file.to_str().unwrap();
    let _ = golden(path, &[1u32, 2, 3], encode);
    let error = golden(path, &[1u32, 7, 3, 4], encode).unwrap_err();
    let Failure::Golden {
        values,
        unread,
        differs,
        unwritten,
        ..
    } = &error
    else {
        panic!("{error:?}");
    };
    assert_eq!((*values, unread, unwritten), (4, &None, &None));
    assert_eq!(
        differs,
        &[
            (1, Some(vec![2, 0, 0, 0]), Some(vec![7, 0, 0, 0])),
            (3, None, Some(vec![4, 0, 0, 0])),
        ]
    );
    assert_eq!(
        error.to_string(),
        format!(
            "golden bytes: 2 of 4 values differ from `{path}`: value 1 encodes to [07 00 00 00], \
             and the file holds [02 00 00 00] (first difference at byte 0); value 3 encodes to \
             [04 00 00 00], and the file has no line for it; it is rewritten with the 4 \
             encodings as they are now: review the change, and commit it if the bytes are meant \
             to change"
        )
    );
    assert_eq!(
        std::fs::read_to_string(&file).unwrap(),
        format!("{GOLDEN_HEADER}\n0 01000000\n1 07000000\n2 03000000\n3 04000000\n")
    );
    // A value fewer: the file's last line has no value now.
    let error = golden(path, &[1u32, 7, 3], encode).unwrap_err();
    assert!(
        error.to_string().starts_with(&format!(
            "golden bytes: 1 of 3 values differ from `{path}`: the file holds [04 00 00 00] for \
             value 3, and there is no such value; "
        )),
        "{error}"
    );
    assert_eq!(golden(path, &[1u32, 7, 3], encode), Ok(()));
}

#[test]
fn long_and_many_differences_are_abbreviated() {
    let file = dir("long").join("values.hex");
    let path = file.to_str().unwrap();
    let page = |fill: u8| -> Vec<u8> {
        let mut bytes: Vec<u8> = (0..=255).collect();
        bytes[100] = fill;
        bytes
    };
    let _ = golden(path, 0..10u8, &page);
    let error = golden(path, 0..10u8, |value| page(value + 1)).unwrap_err();
    let shown = error.to_string();
    assert!(
        shown.starts_with(&format!(
            "golden bytes: 10 of 10 values differ from `{path}`: value 0 encodes to [00 01 02 03 \
             04 05 06 07 .. @92 5c 5d 5e 5f 60 61 62 63 01 65 66 67 68 69 6a 6b .. @248 f8 f9 \
             fa fb fc fd fe ff] (256 bytes), and the file holds [00 01 02 03 04 05 06 07 .. @92 \
             5c 5d 5e 5f 60 61 62 63 00 65 66 67 68 69 6a 6b .. @248 f8 f9 fa fb fc fd fe ff] \
             (256 bytes) (first difference at byte 100); value 1 "
        )),
        "{shown}"
    );
    assert!(shown.contains("; value 7 encodes to "), "{shown}");
    assert!(!shown.contains("; value 8 encodes to "), "{shown}");
    assert!(shown.contains("; and 2 more; it is rewritten"), "{shown}");
}

#[test]
fn a_file_that_is_not_golden_is_rewritten() {
    let dir = dir("not-golden");
    std::fs::create_dir_all(&dir).unwrap();
    for (text, why) in [
        ("0 00\n", "its first line is not the header"),
        (
            &format!("{GOLDEN_HEADER}\n1 00\n") as &str,
            "line 2 is not `0 <hex>`",
        ),
        (
            &format!("{GOLDEN_HEADER}\n0 0\n"),
            "line 2 is not `0 <hex>`",
        ),
        (
            &format!("{GOLDEN_HEADER}\n0 0G\n"),
            "line 2 is not `0 <hex>`",
        ),
        (
            &format!("{GOLDEN_HEADER}\n0 00\n1 FF\n"),
            "line 3 is not `1 <hex>`",
        ),
        (&format!("{GOLDEN_HEADER}\n0\n"), "line 2 is not `0 <hex>`"),
    ] {
        let file = dir.join("values.hex");
        std::fs::write(&file, text).unwrap();
        let path = file.to_str().unwrap();
        let error = golden(path, [0u8], |value| [value]).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "golden bytes: `{path}` is not a golden file: {why}; it is rewritten with the 1 \
                 encoding as they are now: review the change, and commit it if the bytes are \
                 meant to change"
            )
        );
        assert_eq!(golden(path, [0u8], |value| [value]), Ok(()));
    }
}

#[test]
fn relative_to_the_package() {
    // Under `cargo test`, `CARGO_MANIFEST_DIR` is this package's directory;
    // the file goes in the workspace's temporary directory, beside it.
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let tmp = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let Ok(beside) = tmp.strip_prefix(manifest.parent().unwrap()) else {
        return;
    };
    let relative = format!("../{}/golden-relative.hex", beside.display());
    let relative = relative.as_str();
    let file = tmp.join("golden-relative.hex");
    let _ = std::fs::remove_file(&file);
    assert!(golden(relative, [5u8], |value| [value]).is_err());
    assert_eq!(
        std::fs::read_to_string(&file).unwrap(),
        format!("{GOLDEN_HEADER}\n0 05\n")
    );
    std::fs::remove_file(&file).unwrap();
}
