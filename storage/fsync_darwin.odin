package storage

import "core:os"
import "core:sys/posix"

// macOS fsync() only hands the data to the drive; the drive may still hold it
// in its volatile cache. F_FULLFSYNC asks the drive to flush too (what Bitcoin
// Core and LevelDB use on Darwin). Falls back to fsync where the filesystem
// does not support it.
_fsync_durable :: proc(f: ^os.File) -> os.Error {
	F_FULLFSYNC :: 51
	if posix.fcntl(posix.FD(os.fd(f)), posix.FCNTL_Cmd(F_FULLFSYNC)) != -1 {
		return nil
	}
	return os.sync(f)
}
