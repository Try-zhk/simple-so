package main

// ---------------------------------------------------------------------------
// Binary frontend assets
//
// The game ships exactly one binary asset over HTTP: its favicon. It is
// generated once, in memory, from constants -- a 32x32 32bpp icon: ICONDIR
// (6 bytes), one ICONDIRENTRY (16 bytes), then the ICONIMAGE, a
// BITMAPINFOHEADER with no palette and no AND mask followed by bottom-up
// BGRA pixels. The offsets below are the whole format, written out rather
// than packed through a struct because a mistake here is invisible until a
// browser silently ignores the icon:
//
//	 0 ICONDIR.reserved(2)  2 ICONDIR.type(2)=1  4 ICONDIR.count(2)=1
//	 6 width(1)  7 height(1)  8 colors(1)  9 reserved(1)
//	10 planes(2)  12 bpp(2)  14 bytesInRes(4)  18 imageOffset(4)
//	22 BITMAPINFOHEADER (40 bytes, little endian)
//	62 pixel data
//
// biHeight is doubled so the decoder knows there is no AND mask.
// ---------------------------------------------------------------------------

// faviconICO is the Driftline mark: a pale plane over a gold ring on the
// game's dark blue, matching the canvas shooter.
var faviconICO = func() []byte {
	const w, h = 32, 32
	body := w * h * 4
	const dirLen = 6 + 16
	const dibLen = 40
	out := make([]byte, dirLen+dibLen+body)

	// ICONDIR
	out[2] = 1 // type: icon
	out[4] = 1 // one image

	// ICONDIRENTRY
	out[6] = w
	out[7] = h
	out[8] = 0 // palette size
	out[9] = 0 // reserved

	le16 := func(off int, v uint16) {
		out[off] = byte(v)
		out[off+1] = byte(v >> 8)
	}
	le32 := func(off int, v uint32) {
		out[off] = byte(v)
		out[off+1] = byte(v >> 8)
		out[off+2] = byte(v >> 16)
		out[off+3] = byte(v >> 24)
	}

	le16(10, 1)                   // planes
	le16(12, 32)                  // bits per pixel
	le32(14, uint32(dibLen+body)) // bytes in resource
	le32(18, uint32(dirLen))      // offset to the image

	// BITMAPINFOHEADER, starting at 22:
	//   22 biSize(4)   26 biWidth(4)   30 biHeight(4)
	//   34 biPlanes(2) 36 biBitCount(2) 38 biCompression(4)
	//   42 biSizeImage(4)  46 biXPelsPerMeter(4)  50 biYPelsPerMeter(4)
	//   54 biClrUsed(4)   58 biClrImportant(4)
	le32(22, dibLen)       // biSize
	le32(26, w)            // biWidth
	le32(30, h*2)          // biHeight, doubled => no AND mask
	le16(34, 1)            // biPlanes
	le16(36, 32)           // biBitCount
	le32(38, 0)            // biCompression: BI_RGB
	le32(42, uint32(body)) // biSizeImage

	// Pixels, bottom-up. BGRA order.
	px := dirLen + dibLen
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			i := px + ((h-1-y)*w+x)*4
			// Game plate with rounded corners.
			corner := (x < 4 || x > w-5) && (y < 4 || y > h-5)
			// Gold ring centred on the plate.
			dx, dy := x-15, y-15
			dist2 := dx*dx + dy*dy
			ring := dist2 >= 90 && dist2 <= 150
			// Pale plane: a triangle pointing up.
			plane := y >= 8 && y <= 23 && x >= 15-(y-8)/2 && x <= 16+(y-8)/2
			switch {
			case corner:
				out[i], out[i+1], out[i+2], out[i+3] = 0, 0, 0, 0
			case plane:
				out[i], out[i+1], out[i+2], out[i+3] = 247, 238, 232, 255
			case ring:
				out[i], out[i+1], out[i+2], out[i+3] = 94, 215, 255, 255
			default:
				out[i], out[i+1], out[i+2], out[i+3] = 58, 35, 22, 255
			}
		}
	}
	return out
}()
