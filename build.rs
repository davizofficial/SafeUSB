fn main() {
    #[cfg(target_os = "windows")]
    {
        let mut res = winres::WindowsResource::new();
        res.set_icon("assets/icon/safeusb.ico");
        let _ = res.compile();
    }
}
