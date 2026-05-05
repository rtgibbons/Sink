// Magic-byte image sniffing. Never trust client-supplied Content-Type.

export type SniffedImageType = 'image/jpeg' | 'image/png' | 'image/webp' | 'image/gif'

export function sniffImageType(buf: ArrayBuffer): SniffedImageType | null {
  const u8 = new Uint8Array(buf)
  if (u8.length < 4)
    return null

  // JPEG: FF D8 FF
  if (u8[0] === 0xFF && u8[1] === 0xD8 && u8[2] === 0xFF)
    return 'image/jpeg'

  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (u8.length >= 8 && u8[0] === 0x89 && u8[1] === 0x50 && u8[2] === 0x4E && u8[3] === 0x47
    && u8[4] === 0x0D && u8[5] === 0x0A && u8[6] === 0x1A && u8[7] === 0x0A) {
    return 'image/png'
  }

  // GIF: GIF87a or GIF89a
  if (u8.length >= 6 && u8[0] === 0x47 && u8[1] === 0x49 && u8[2] === 0x46 && u8[3] === 0x38
    && (u8[4] === 0x37 || u8[4] === 0x39) && u8[5] === 0x61) {
    return 'image/gif'
  }

  // WebP: RIFF....WEBP
  if (u8.length >= 12 && u8[0] === 0x52 && u8[1] === 0x49 && u8[2] === 0x46 && u8[3] === 0x46
    && u8[8] === 0x57 && u8[9] === 0x45 && u8[10] === 0x42 && u8[11] === 0x50) {
    return 'image/webp'
  }

  return null
}
