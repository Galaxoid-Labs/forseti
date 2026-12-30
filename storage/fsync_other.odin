#+build !darwin
package storage

import "core:os"

_fsync_durable :: proc(f: ^os.File) -> os.Error {
	return os.sync(f)
}
