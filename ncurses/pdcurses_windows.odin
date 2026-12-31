// The Windows side of this package: the same names as ncurses.odin, bound to
// PDCurses 3.9 (console port, built wide + UTF-8 by deps/build.ps1). The
// values that differ from ncurses are the attribute bits, the color-pair
// shift, the color numbers (PDCurses orders them BGR) and KEY_RESIZE.
package ncurses

import "core:c"

foreign import pdcurses {
	"../deps/lib/pdcurses.lib",
	"system:user32.lib",
	"system:advapi32.lib",
}

WINDOW :: struct {} // opaque

// chtype is 32 bits: 16 of character, 8 of attributes, 8 of color pair.
A_NORMAL :: c.int(0)
A_BOLD :: c.int(0x00800000)
A_DIM :: c.int(0) // PDCurses has no dim
A_REVERSE :: c.int(0x00200000)

// COLOR_PAIR(n) — the C macro is ((n) << 24) & A_COLOR.
color_pair :: proc(n: c.int) -> c.int {
	return n << 24
}

COLOR_BLACK :: c.short(0)
COLOR_BLUE :: c.short(1)
COLOR_GREEN :: c.short(2)
COLOR_CYAN :: c.short(3)
COLOR_RED :: c.short(4)
COLOR_MAGENTA :: c.short(5)
COLOR_YELLOW :: c.short(6)
COLOR_WHITE :: c.short(7)
COLOR_DEFAULT :: c.short(-1) // with use_default_colors

ERR :: c.int(-1)
KEY_RESIZE :: c.int(0x222)

KEY_DOWN      :: c.int(0x102)
KEY_UP        :: c.int(0x103)
KEY_LEFT      :: c.int(0x104)
KEY_RIGHT     :: c.int(0x105)
KEY_BACKSPACE :: c.int(0x107)
KEY_ENTER     :: c.int(0x157)

FILE :: struct {}   // opaque libc FILE
SCREEN :: struct {} // opaque

@(default_calling_convention = "c")
foreign pdcurses {
	@(link_name = "initscr")
	_initscr :: proc() -> ^WINDOW ---
	newterm :: proc(type: cstring, outfd: ^FILE, infd: ^FILE) -> ^SCREEN ---
	endwin :: proc() -> c.int ---
	cbreak :: proc() -> c.int ---
	noecho :: proc() -> c.int ---
	curs_set :: proc(visibility: c.int) -> c.int ---
	keypad :: proc(win: ^WINDOW, yes: c.bool) -> c.int ---
	nodelay :: proc(win: ^WINDOW, yes: c.bool) -> c.int ---

	erase :: proc() -> c.int ---
	refresh :: proc() -> c.int ---
	mvaddnstr :: proc(y, x: c.int, str: cstring, n: c.int) -> c.int ---
	attron :: proc(attrs: c.int) -> c.int ---
	attroff :: proc(attrs: c.int) -> c.int ---

	start_color :: proc() -> c.int ---
	use_default_colors :: proc() -> c.int ---
	init_pair :: proc(pair, fg, bg: c.short) -> c.int ---
	has_colors :: proc() -> c.bool ---

	wgetch :: proc(win: ^WINDOW) -> c.int ---
	resize_term :: proc(nlines, ncols: c.int) -> c.int ---
	getmaxx :: proc(win: ^WINDOW) -> c.int ---
	getmaxy :: proc(win: ^WINDOW) -> c.int ---

	newwin :: proc(nlines, ncols, begin_y, begin_x: c.int) -> ^WINDOW ---
	delwin :: proc(win: ^WINDOW) -> c.int ---
	box :: proc(win: ^WINDOW, verch, horch: c.uint) -> c.int ---
	werase :: proc(win: ^WINDOW) -> c.int ---
	mvwaddnstr :: proc(win: ^WINDOW, y, x: c.int, str: cstring, n: c.int) -> c.int ---
	wattron :: proc(win: ^WINDOW, attrs: c.int) -> c.int ---
	wattroff :: proc(win: ^WINDOW, attrs: c.int) -> c.int ---
	wnoutrefresh :: proc(win: ^WINDOW) -> c.int ---
	doupdate :: proc() -> c.int ---
}

// stdscr is a DATA symbol in the library; a foreign variable is a DLL import on
// Windows and does not resolve against a static library. initscr returns the
// same pointer, so it is kept here.
stdscr: ^WINDOW

initscr :: proc "c" () -> ^WINDOW {
	stdscr = _initscr()
	return stdscr
}

// getch is a macro in PDCurses. After a resize PDCurses keeps its old screen
// size until resize_term(0, 0) is called; ncurses does that by itself.
getch :: proc "c" () -> c.int {
	ch := wgetch(stdscr)
	if ch == KEY_RESIZE {
		resize_term(0, 0)
	}
	return ch
}

// The console needs no locale setup (the library is built for UTF-8), and
// there is no /dev/tty to open: callers fall back to initscr.
LC_ALL :: c.int(0)

setlocale :: proc "c" (category: c.int, locale: cstring) -> cstring {
	return nil
}

fopen :: proc "c" (path: cstring, mode: cstring) -> ^FILE {
	return nil
}
