"""X11 input via the system Xlib and XTest libraries. No Python Xlib required."""
import ctypes as C


class XTest:
    def __init__(self, space):
        self.space = space
        self.held = set()
        self.wheels = [0, 0]
        self.x = C.CDLL("libX11.so.6")
        self.xt = C.CDLL("libXtst.so.6")
        ptr, num = C.c_void_p, C.c_int
        self.x.XOpenDisplay.argtypes = [C.c_char_p]
        self.x.XOpenDisplay.restype = ptr
        self.x.XCloseDisplay.argtypes = [ptr]
        self.x.XFlush.argtypes = [ptr]
        self.x.XDefaultScreen.argtypes = [ptr]
        self.x.XDisplayWidth.argtypes = [ptr, num]
        self.x.XDisplayHeight.argtypes = [ptr, num]
        self.xt.XTestQueryExtension.argtypes = [ptr] + [C.POINTER(num)] * 4
        self.xt.XTestFakeMotionEvent.argtypes = [ptr, num, num, num, C.c_ulong]
        self.xt.XTestFakeRelativeMotionEvent.argtypes = [ptr, num, num, C.c_ulong]
        for fn in (self.xt.XTestFakeButtonEvent, self.xt.XTestFakeKeyEvent):
            fn.argtypes = [ptr, C.c_uint, num, C.c_ulong]
        self.d = self.x.XOpenDisplay(None)
        if not self.d:
            raise OSError("cannot open the current X display")
        info = [num() for _ in range(4)]
        if not self.xt.XTestQueryExtension(self.d, *map(C.byref, info)):
            self.close()
            raise OSError("the X server does not provide XTEST")
        screen = self.x.XDefaultScreen(self.d)
        self.size = (self.x.XDisplayWidth(self.d, screen), self.x.XDisplayHeight(self.d, screen))

    def motion(self, x, y, rel=False):
        if rel:
            self.xt.XTestFakeRelativeMotionEvent(self.d, x, y, 0)
        else:
            pos = [round(min(max(v, 0), n - 1) * (d - 1) / max(1, n - 1))
                   for v, n, d in zip((x, y), self.space, self.size)]
            self.xt.XTestFakeMotionEvent(self.d, -1, *pos, 0)
        self.x.XFlush(self.d)

    def _press(self, kind, code, down):
        fn = self.xt.XTestFakeKeyEvent if kind == "key" else self.xt.XTestFakeButtonEvent
        if down:
            self.held.add((kind, code))
        else:
            self.held.discard((kind, code))
        fn(self.d, code, int(down), 0)
        self.x.XFlush(self.d)

    def key(self, code, pressed):
        from parsec4linux.input import linux_keycode
        evdev = linux_keycode(code)
        if evdev is not None and 0 <= evdev <= 247:
            self._press("key", evdev + 8, pressed)  # Xorg evdev keycode offset

    def button(self, code, pressed):
        button = {1: 1, 2: 2, 3: 3, 4: 8, 5: 9}.get(code)
        if button:
            self._press("button", button, pressed)

    def wheel(self, x, y):
        for axis, value, positive, negative in ((0, x, 7, 6), (1, y, 4, 5)):
            self.wheels[axis] += value
            steps = int(self.wheels[axis] / 120)
            self.wheels[axis] -= 120 * steps
            button = positive if steps > 0 else negative
            for _ in range(min(100, abs(steps))):
                self._press("button", button, True)
                self._press("button", button, False)

    def close(self):
        for kind, code in list(self.held):
            self._press(kind, code, False)
        self.x.XCloseDisplay(self.d)
