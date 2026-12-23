//go:build !unix

package deploylog

// oNoFollow is unavailable off-unix; there safefs fails closed, so Begin never gets as far as the open.
const oNoFollow = 0
