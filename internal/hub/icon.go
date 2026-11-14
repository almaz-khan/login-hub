package hub

import (
	_ "embed"
	"net/http"
	"strings"
)

// The hub's icon: inline on its own pages (their CSP allows only data: images, so no <link> to a
// file there: iPhones ask for /apple-touch-icon.png on their own), and as files for the admin UI's
// tab and home screens.

//go:embed favicon.svg
var faviconSVG string

//go:embed apple-touch-icon.png
var appleTouchIcon []byte

// iconLinks: the <link> for a page's <head>
var iconLinks = `<link rel="icon" href="data:image/svg+xml,` +
	strings.NewReplacer(`"`, `'`, "#", "%23", "\n", "").Replace(faviconSVG) + `">`

func serveIcon(contentType string, blob []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Cache-Control", "public, max-age=86400")
		if r.Method == http.MethodHead {
			return
		}
		_, _ = w.Write(blob)
	}
}

var (
	serveFavicon        = serveIcon("image/svg+xml", []byte(faviconSVG))
	serveAppleTouchIcon = serveIcon("image/png", appleTouchIcon)
)
