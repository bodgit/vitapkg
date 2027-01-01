package vitapkg

import "crypto/sha256"

type digest struct {
	CMACHash       [0x10]byte
	NpDrmSignature [0x28]byte
	SHA1Hash       [0x08]byte
}

type header struct {
	Magic          uint32
	Revision       uint16
	PkgType        uint16
	MetadataOffset uint32
	MetadataCount  uint32
	MetadataSize   uint32
	ItemCount      uint32
	TotalSize      uint64
	DataOffset     uint64
	DataSize       uint64
	Content        [0x30]byte
	Digest         [0x10]byte
	DataRiv        [0x10]byte
}

type extendedHeader struct {
	Magic                    uint32
	_                        uint32
	ExtHdrSize               uint32
	ExtDataSize              uint32 // RSA Size
	MainExtHeadersHMACOffset uint32 // Header RSA offset
	MetadataHeaderHMACOffset uint32 // Metadata RSA offset
	TailOffset               uint64 // Data RSA offset
	_                        uint32
	PkgKeyID                 uint32
	FullHeaderHMACOffset     uint32 // All header RSA offset
	_                        [0x14]byte
}

type metadataHeader struct {
	Type uint32
	Size uint32
}

type itemEntries struct {
	Offset uint32
	Size   uint32
	Digest [sha256.Size]byte
}

type sfoInfo struct {
	Offset uint32
	Size   uint32
	_      uint32
	_      uint32
	_      uint64
	Digest [sha256.Size]byte
}

type unknownInfo struct {
	Offset uint32
	Size   uint32
	_      [32]byte
	Digest [sha256.Size]byte
}

type entiretyInfo struct {
	Offset uint32
	Size   uint32
	Flags  uint16
	_      [14]byte
	Digest [sha256.Size]byte
}

type selfInfo struct {
	Offset uint32
	Size   uint32
	_      [16]byte
	Digest [sha256.Size]byte
}

type itemEntry struct {
	FilenameOffset uint32
	FilenameSize   uint32
	DataOffset     uint64
	DataSize       uint64
	Flags          uint32
	_              uint32
}

func (e *itemEntry) isDir() bool {
	switch e.Flags & itemTypeMask {
	case itemTypeDirectory, itemTypePFSDirectory:
		return true
	default:
		return false
	}
}
