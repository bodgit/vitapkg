package vitapkg

const (
	magic         = 0x7f504b47 // ".PKG"
	extendedMagic = 0x7f657874 // ".ext"
)

const (
	_ = iota
	pkgPS3
	pkgPSP // PSP and Vita
)

const (
	_ = iota
	_
	metadataContentType
	_
	_
	_
	_
	_
	_
	_
	_
	_
	_
	metadataItemEntries
	metadataParamSFO
	metadataUnknownInfo
	metadataEntiretyInfo
	_
	metadataSelfInfo
)

// Item entry types, held in the low byte of itemEntry.Flags.
const (
	itemTypeMask = 0xff

	itemTypeDirectory    = 4
	itemTypePFSDirectory = 18
)

// In PSP packages the top byte of itemEntry.Flags picks the item's key:
// itemKeyPSP for the PSP key, anything else for the PS3 key.
const (
	itemKeyShift = 24
	itemKeyPSP   = 0x90
)

// pkgKeyTypeMask extracts the key type from extendedHeader.PkgKeyID.
const pkgKeyTypeMask = 0x7
