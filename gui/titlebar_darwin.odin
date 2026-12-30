package gui

// macOS-only: give the dashboard window a transparent/unified titlebar. The
// titlebar background is made transparent and painted the same color as the
// dashboard, so it reads as one seamless surface — but WITHOUT extending the
// GL content under it (FullSizeContentView), which would push content under
// the traffic-light buttons and let GLFW's view swallow window drags. This
// way the ~28px titlebar strip stays a real, draggable macOS titlebar that
// simply matches the content color. Darwin-only via the _darwin.odin suffix;
// titlebar_other.odin stubs it elsewhere.
//
// These calls go through the Objective-C runtime directly (objc_msgSend)
// instead of Odin's AppKit bindings: the bindings moved from
// core:sys/darwin/Foundation to vendor:darwin/AppKit between Odin releases
// (with renamed/re-typed procs), so any binding import builds on one
// toolchain and breaks on the other. The runtime ABI is stable across all of
// them. AppKit itself is already linked by vendor:raylib (Cocoa.framework).

import "core:dynlib"

@(private = "file")
Id :: distinct rawptr
@(private = "file")
Sel :: distinct rawptr

// The runtime entry points are resolved with dlsym rather than declared as
// foreign procs: base:runtime already declares objc_msgSend/sel_registerName
// with its own (toolchain-specific) signatures, and a second foreign
// declaration with a different type is a compile error.
@(private = "file")
objc_getClass: proc "c" (name: cstring) -> Id
@(private = "file")
sel_registerName: proc "c" (name: cstring) -> Sel
// Untyped trampoline: cast to the exact signature of each message.
@(private = "file")
objc_msgSend: rawptr

@(private = "file")
_objc_ready :: proc() -> bool {
	if objc_msgSend != nil {
		return true
	}
	lib, ok := dynlib.load_library("/usr/lib/libobjc.A.dylib")
	if !ok {
		return false
	}
	get_class, ok1 := dynlib.symbol_address(lib, "objc_getClass")
	reg_name, ok2 := dynlib.symbol_address(lib, "sel_registerName")
	msg_send, ok3 := dynlib.symbol_address(lib, "objc_msgSend")
	if !ok1 || !ok2 || !ok3 {
		return false
	}
	objc_getClass = cast(proc "c" (name: cstring) -> Id)get_class
	sel_registerName = cast(proc "c" (name: cstring) -> Sel)reg_name
	objc_msgSend = msg_send
	return true
}

@(private = "file")
_send :: proc(obj: Id, sel: cstring) -> Id {
	f := cast(proc "c" (_: Id, _: Sel) -> Id)objc_msgSend
	return f(obj, sel_registerName(sel))
}

@(private = "file")
_send_id :: proc(obj: Id, sel: cstring, arg: Id) -> Id {
	f := cast(proc "c" (_: Id, _: Sel, _: Id) -> Id)objc_msgSend
	return f(obj, sel_registerName(sel), arg)
}

@(private = "file")
_shared_app :: proc() -> Id {
	if !_objc_ready() {
		return nil
	}
	cls := objc_getClass("NSApplication")
	if cls == nil {
		return nil
	}
	return _send(cls, "sharedApplication")
}

// Apply the transparent titlebar. `bg` is the dashboard background color
// (RGBA bytes) so the titlebar matches it. Call once after InitWindow.
apply_transparent_titlebar :: proc(bg: [4]u8) {
	app := _shared_app()
	if app == nil {
		return
	}
	win := _send(app, "keyWindow")
	if win == nil {
		win = _send(app, "mainWindow")
	}
	if win == nil {
		wins := _send(app, "windows")
		if wins != nil {
			win = _send(wins, "lastObject")
		}
	}
	if win == nil {
		return
	}

	color_cls := objc_getClass("NSColor")
	if color_cls == nil {
		return
	}
	// CGFloat is f64 on every 64-bit Apple target.
	color_f := cast(proc "c" (_: Id, _: Sel, r, g, b, a: f64) -> Id)objc_msgSend
	color := color_f(
		color_cls,
		sel_registerName("colorWithSRGBRed:green:blue:alpha:"),
		f64(bg[0]) / 255.0,
		f64(bg[1]) / 255.0,
		f64(bg[2]) / 255.0,
		f64(bg[3]) / 255.0,
	)
	_send_id(win, "setBackgroundColor:", color)

	bool_f := cast(proc "c" (_: Id, _: Sel, _: bool))objc_msgSend
	bool_f(win, sel_registerName("setTitlebarAppearsTransparent:"), true)

	// NSWindowTitleHidden = 1 (NSWindowTitleVisibility is an NSInteger enum).
	int_f := cast(proc "c" (_: Id, _: Sel, _: int))objc_msgSend
	int_f(win, sel_registerName("setTitleVisibility:"), 1)
}

// macOS-only: set the Dock (application) icon at runtime from embedded PNG
// bytes. This works for a CLI binary launched from Terminal — no .app bundle
// needed — so `forseti --gui` and `forseti-gui` both get a Dock icon without
// packaging.
set_dock_icon :: proc(png: []byte) {
	app := _shared_app()
	if app == nil || len(png) == 0 {
		return
	}
	data_cls := objc_getClass("NSData")
	image_cls := objc_getClass("NSImage")
	if data_cls == nil || image_cls == nil {
		return
	}
	// initWithBytes:length: copies, so `png` need not outlive the call.
	data_f := cast(proc "c" (_: Id, _: Sel, bytes: rawptr, length: uint) -> Id)objc_msgSend
	data := data_f(_send(data_cls, "alloc"), sel_registerName("initWithBytes:length:"), raw_data(png), uint(len(png)))
	if data == nil {
		return
	}
	img := _send_id(_send(image_cls, "alloc"), "initWithData:", data)
	if img == nil {
		return
	}
	_send_id(app, "setApplicationIconImage:", img)
}
