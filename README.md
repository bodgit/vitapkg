[![GitHub release](https://img.shields.io/github/v/release/bodgit/vitapkg)](https://github.com/bodgit/vitapkg/releases)
[![Build Status](https://img.shields.io/github/actions/workflow/status/bodgit/vitapkg/build.yml?branch=main)](https://github.com/bodgit/vitapkg/actions?query=workflow%3ABuild)
[![Coverage Status](https://coveralls.io/repos/github/bodgit/vitapkg/badge.svg?branch=main)](https://coveralls.io/github/bodgit/vitapkg?branch=main)
[![GoDoc](https://godoc.org/github.com/bodgit/vitapkg?status.svg)](https://godoc.org/github.com/bodgit/vitapkg)
![GitHub go.mod Go version](https://img.shields.io/github/go-mod/go-version/bodgit/vitapkg)

# vitapkg

Golang library for reading the `.pkg` files Sony used to distribute PS Vita,
PSP, PlayStation Mobile and PS1 Classic titles on the PlayStation Store.

Entries are decrypted, checked against the package's digests and signatures, and
returned with the names and layout
[pkg2zip](https://github.com/mmozeiko/pkg2zip) gives them:

| Package | Directory |
|---|---|
| Vita app | `app/<TITLE_ID>` |
| Vita update | `patch/<TITLE_ID>` |
| Vita DLC | `addcont/<TITLE_ID>/<DLC ID>` |
| Vita theme | `bgdl/t/<task>/<TITLE_ID>` |
| PlayStation Mobile | `psm/<TITLE_ID>` |
| PSP game, Mini, PC Engine or Neo Geo title | `pspemu/PSP/GAME/<DISC_ID>` |
| PSP theme | `pspemu/PSP/THEME` |
| PS1 Classic | `pspemu/PSP/GAME/<DISC_ID>` |

PS3 packages and debug packages aren't supported.

## Usage

```golang
package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"os"

	"github.com/bodgit/vitapkg"
)

func main() {
	f, err := os.Open("game.pkg")
	if err != nil {
		log.Fatal(err)
	}
	defer f.Close()

	// Use vitapkg.WithZRIF or vitapkg.WithRIF to supply a licence
	r, err := vitapkg.NewReader(f)
	if err != nil {
		log.Fatal(err)
	}
	defer r.Close()

	for {
		hdr, err := r.Next()
		if errors.Is(err, io.EOF) {
			break // The whole package has been read and is valid
		}

		if err != nil {
			log.Fatal(err)
		}

		// Read the contents of the entry from r
		fmt.Println(hdr.Name, hdr.Size)
	}
}
```

The digest of the whole package can only be checked once all of it has been
read, so don't rely on the entries until `Next` has returned `io.EOF`.

The contents of a Vita title are still encrypted by the console's own file
system protection, and a PSP or PS1 title's `EBOOT.PBP` is still encrypted too.
For the PSP formats see [github.com/bodgit/psp](https://github.com/bodgit/psp).

## Credits

The package format, its keys and the layout of the extracted files come from
[pkg2zip](https://github.com/mmozeiko/pkg2zip), which is in the public domain,
and the [PS3 Developer wiki](https://www.psdevwiki.com/ps3/PKG_files). The zRIF
dictionary and the task databases of Vita themes are copied from pkg2zip.

## Licence

BSD 3-Clause License.
