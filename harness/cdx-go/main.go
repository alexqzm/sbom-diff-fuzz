// cdx-go: обвязка для cyclonedx-go. Читает CycloneDX JSON из файла и печатает
// «сырое наблюдение» в общем формате sbom-diff-fuzz (см. sbomdiff/model.py).
// Нормализация purl выполняется на стороне Python, здесь только извлечение.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime/debug"

	cdx "github.com/CycloneDX/cyclonedx-go"
)

type rawComponent struct {
	BOMRef  string      `json:"bom_ref"`
	Group   string      `json:"group"`
	Name    string      `json:"name"`
	Version string      `json:"version"`
	Purl    string      `json:"purl"`
	Hashes  [][2]string `json:"hashes"`
	Depth   int         `json:"depth"`
}

type rawObservation struct {
	Status       string         `json:"status"`
	Error        string         `json:"error,omitempty"`
	SpecVersion  string         `json:"spec_version,omitempty"`
	Components   []rawComponent `json:"components"`
	Dependencies [][2]string    `json:"dependencies"`
}

func walk(cs *[]cdx.Component, depth int, out *[]rawComponent) {
	if cs == nil {
		return
	}
	for _, c := range *cs {
		rc := rawComponent{BOMRef: c.BOMRef, Group: c.Group, Name: c.Name,
			Version: c.Version, Purl: c.PackageURL, Depth: depth, Hashes: [][2]string{}}
		if c.Hashes != nil {
			for _, h := range *c.Hashes {
				rc.Hashes = append(rc.Hashes, [2]string{string(h.Algorithm), h.Value})
			}
		}
		*out = append(*out, rc)
		walk(c.Components, depth+1, out)
	}
}

func emit(o rawObservation) {
	enc := json.NewEncoder(os.Stdout)
	_ = enc.Encode(o)
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: cdx-go <bom.json>")
		os.Exit(2)
	}
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		if bi, ok := debug.ReadBuildInfo(); ok {
			for _, d := range bi.Deps {
				if d.Path == "github.com/CycloneDX/cyclonedx-go" {
					fmt.Println(d.Version)
				}
			}
		}
		return
	}
	f, err := os.Open(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	defer f.Close()
	var bom cdx.BOM
	if err := cdx.NewBOMDecoder(f, cdx.BOMFileFormatJSON).Decode(&bom); err != nil {
		emit(rawObservation{Status: "rejected", Error: err.Error(),
			Components: []rawComponent{}, Dependencies: [][2]string{}})
		return
	}
	o := rawObservation{Status: "accepted", SpecVersion: bom.SpecVersion.String(),
		Components: []rawComponent{}, Dependencies: [][2]string{}}
	walk(bom.Components, 0, &o.Components)
	if bom.Dependencies != nil {
		for _, d := range *bom.Dependencies {
			if d.Dependencies == nil {
				continue
			}
			for _, t := range *d.Dependencies {
				o.Dependencies = append(o.Dependencies, [2]string{d.Ref, t})
			}
		}
	}
	emit(o)
}
