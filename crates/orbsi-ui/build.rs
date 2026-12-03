fn main() {
    #[cfg(windows)]
    {
        println!("cargo:rerun-if-changed=../../assets/orbsi.ico");
        let mut res = tauri_winres::WindowsResource::new();
        res.set_icon("../../assets/orbsi.ico");
        res.set("ProductName", "Orbsi");
        res.set("FileDescription", "Orbsi · SI TUN Proxy Client");
        res.set("LegalCopyright", "Copyright (c) 2026 Orbsi Contributors");
        if let Err(err) = res.compile() {
            panic!("failed to embed Windows icon resource: {err}");
        }
    }
}
