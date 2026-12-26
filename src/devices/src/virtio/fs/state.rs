//! How the state of a file system is written into a snapshot.

use std::io;

use bincode::config::standard;
use bincode::{Decode, Encode};

pub fn encode(state: impl Encode) -> Vec<u8> {
    bincode::encode_to_vec(state, standard()).expect("encoding to memory doesn't fail")
}

pub fn decode<T: Decode<()>>(state: &[u8]) -> io::Result<T> {
    let (state, _) = bincode::decode_from_slice(state, standard())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(state)
}

#[cfg(all(test, unix))]
mod tests {
    use std::ffi::CStr;
    use std::fs::{self, File};
    use std::io::{self, Read, Write};
    use std::os::unix::fs::FileExt;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::{env, process};

    use super::super::filesystem::{
        Context, FileSystem, FsOptions, ZeroCopyReader, ZeroCopyWriter,
    };
    use super::super::fuse::ROOT_ID;
    use super::super::inode_alloc::InodeAllocator;
    use super::super::passthrough::{Config, PassthroughFs};

    const CTX: Context = Context {
        uid: 0,
        gid: 0,
        pid: 0,
    };

    // As the guest gives them.
    const O_RDWR: u32 = 0o2;
    const O_WRONLY: u32 = 0o1;
    const O_TRUNC: u32 = 0o1000;
    const O_APPEND: u32 = 0o2000;

    struct Buffer(Vec<u8>);

    impl Write for Buffer {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.0.write(data)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl ZeroCopyWriter for Buffer {
        fn write_from(&mut self, f: &File, count: usize, off: u64) -> io::Result<usize> {
            let mut data = vec![0; count];
            let len = f.read_at(&mut data, off)?;
            self.0.extend(&data[..len]);
            Ok(len)
        }
    }

    impl Read for Buffer {
        fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
            self.0.as_slice().read(data)
        }
    }

    impl ZeroCopyReader for Buffer {
        fn read_to(&mut self, f: &File, count: usize, off: u64) -> io::Result<usize> {
            f.write_at(&self.0[..count], off)
        }

        fn append_to(&mut self, mut f: &File, count: usize) -> io::Result<usize> {
            f.write(&self.0[..count])
        }
    }

    struct Share {
        dir: PathBuf,
        fs: PassthroughFs,
    }

    impl Share {
        fn new(name: &str) -> Self {
            let dir = env::temp_dir().join(format!("libkrun-state-{}-{name}", process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(dir.join("folder")).unwrap();
            fs::write(dir.join("folder/file"), b"contents").unwrap();
            let fs = Self::filesystem(&dir);
            fs.init(FsOptions::empty()).unwrap();
            Self { dir, fs }
        }

        fn filesystem(dir: &Path) -> PassthroughFs {
            let cfg = Config {
                root_dir: dir.to_owned(),
                xattr: false,
                ..Default::default()
            };
            PassthroughFs::new(cfg, Arc::new(InodeAllocator::new())).unwrap()
        }

        /// Goes on with a new file system, as in a restored VM, after something has changed.
        fn restored(&mut self, change: impl FnOnce(&Path)) {
            let state = self.fs.save_state();
            let fs = Self::filesystem(&self.dir);
            self.fs.destroy();
            change(&self.dir);
            fs.restore_state(&state).unwrap();
            self.fs = fs;
        }

        fn lookup(&self, parent: u64, name: &CStr) -> u64 {
            self.fs.lookup(CTX, parent, name).unwrap().inode
        }

        fn open(&self, inode: u64, flags: u32) -> u64 {
            self.fs.open(CTX, inode, false, flags).unwrap().0.unwrap()
        }

        fn read(&self, inode: u64, handle: u64) -> io::Result<Vec<u8>> {
            let mut buffer = Buffer(Vec::new());
            self.fs
                .read(CTX, inode, handle, &mut buffer, 100, 0, None, 0)?;
            Ok(buffer.0)
        }

        fn write(&self, inode: u64, handle: u64, data: &[u8], offset: u64) {
            let len = data.len();
            let buffer = Buffer(data.to_vec());
            let written = self.fs.write(
                CTX, inode, handle, buffer, len as u32, offset, None, false, false, 0,
            );
            assert_eq!(written.unwrap(), len);
        }

        fn names(&self, inode: u64, handle: u64) -> Vec<String> {
            let mut names = Vec::new();
            self.fs
                .readdir(CTX, inode, handle, 4096, 0, |entry| {
                    names.push(String::from_utf8(entry.name.to_vec()).unwrap());
                    Ok(1)
                })
                .unwrap();
            names.retain(|name| !name.starts_with('.'));
            names.sort();
            names
        }
    }

    impl Drop for Share {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn inodes_and_handles_stay_usable() {
        let mut share = Share::new("usable");
        let folder = share.lookup(ROOT_ID, c"folder");
        let file = share.lookup(folder, c"file");
        let open_folder = share.fs.opendir(CTX, folder, 0).unwrap().0.unwrap();
        let open_to_read = share.open(file, 0);
        let open_to_write = share.open(file, O_RDWR | O_TRUNC);
        share.write(file, open_to_write, b"written", 0);

        share.restored(|_| ());

        assert_eq!(share.read(file, open_to_read).unwrap(), b"written");
        share.write(file, open_to_write, b"W", 0);
        assert_eq!(share.read(file, open_to_write).unwrap(), b"Written");
        assert_eq!(share.names(folder, open_folder), ["file"]);
        assert_eq!(share.lookup(ROOT_ID, c"folder"), folder);
        assert_eq!(share.lookup(folder, c"file"), file);

        let new = share.lookup(ROOT_ID, c".");
        assert_eq!(new, ROOT_ID);
        fs::write(share.dir.join("new"), b"").unwrap();
        assert!(share.lookup(ROOT_ID, c"new") > file);
        assert!(share.open(file, 0) > open_to_write);
        assert!(
            share
                .fs
                .release(CTX, file, 0, open_to_read, false, false, None)
                .is_ok()
        );
    }

    #[test]
    fn a_handle_that_appends_still_does() {
        let mut share = Share::new("append");
        let folder = share.lookup(ROOT_ID, c"folder");
        let file = share.lookup(folder, c"file");
        let handle = share.open(file, O_WRONLY | O_APPEND);

        share.restored(|_| ());

        share.write(file, handle, b" and more", 8);
        let contents = fs::read(share.dir.join("folder/file")).unwrap();
        assert_eq!(contents, b"contents and more");
    }

    #[test]
    fn references_are_still_counted() {
        let mut share = Share::new("references");
        let folder = share.lookup(ROOT_ID, c"folder");
        assert_eq!(share.lookup(ROOT_ID, c"folder"), folder);
        share.fs.forget(CTX, folder, 1);

        share.restored(|_| ());

        assert!(share.fs.getattr(CTX, folder, None).is_ok());
        share.fs.forget(CTX, folder, 1);
        assert!(share.fs.getattr(CTX, folder, None).is_err());
    }

    #[test]
    fn a_file_that_was_replaced_is_not_taken_for_the_old_one() {
        let mut share = Share::new("replaced");
        let folder = share.lookup(ROOT_ID, c"folder");
        let file = share.lookup(folder, c"file");
        let handle = share.open(file, 0);

        share.restored(|dir| {
            fs::write(dir.join("other"), b"other").unwrap();
            fs::rename(dir.join("other"), dir.join("folder/file")).unwrap();
        });

        assert!(share.read(file, handle).is_err());
        assert!(share.fs.getattr(CTX, file, None).is_err());
        let new = share.lookup(folder, c"file");
        assert_ne!(new, file);
        assert_eq!(share.read(new, share.open(new, 0)).unwrap(), b"other");
    }

    #[test]
    fn a_file_that_was_deleted_is_gone() {
        let mut share = Share::new("deleted");
        let folder = share.lookup(ROOT_ID, c"folder");
        let file = share.lookup(folder, c"file");
        let handle = share.open(file, 0);
        share.fs.unlink(CTX, folder, c"file").unwrap();
        assert_eq!(share.read(file, handle).unwrap(), b"contents");

        share.restored(|_| ());

        assert!(share.read(file, handle).is_err());
        assert!(share.fs.getattr(CTX, folder, None).is_ok());
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn a_file_that_was_moved_is_found() {
        let mut share = Share::new("moved");
        let folder = share.lookup(ROOT_ID, c"folder");
        let file = share.lookup(folder, c"file");
        let handle = share.open(file, 0);

        share.restored(|dir| fs::rename(dir.join("folder"), dir.join("moved")).unwrap());

        assert_eq!(share.read(file, handle).unwrap(), b"contents");
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn a_symlink_in_place_of_a_folder_is_not_followed() {
        let mut share = Share::new("symlink");
        let folder = share.lookup(ROOT_ID, c"folder");
        let file = share.lookup(folder, c"file");

        share.restored(|dir| {
            fs::rename(dir.join("folder"), dir.join("moved")).unwrap();
            std::os::unix::fs::symlink("moved", dir.join("folder")).unwrap();
        });

        assert!(share.fs.getattr(CTX, folder, None).is_err());
        assert!(share.fs.getattr(CTX, file, None).is_err());
    }

    #[test]
    fn a_share_whose_folder_is_gone_is_not_restored() {
        let share = Share::new("gone");
        let state = share.fs.save_state();
        let fs = Share::filesystem(&share.dir);
        fs::remove_dir_all(&share.dir).unwrap();
        assert!(fs.restore_state(&state).is_err());
    }

    #[test]
    fn a_state_that_is_cut_off_is_rejected() {
        let share = Share::new("cut");
        let state = share.fs.save_state();
        let fs = Share::filesystem(&share.dir);
        assert!(fs.restore_state(&state[..state.len() - 1]).is_err());
    }
}
