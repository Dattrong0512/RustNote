fn main() {
    #[cfg(windows)]
    {
        let icon = std::path::Path::new("../../assets/rustnote.ico");
        if icon.exists() {
            let mut resource = winresource::WindowsResource::new();
            resource.set_icon(icon.to_str().expect("icon path"));
            resource.compile().expect("compile Windows icon resource");
        }
        println!("cargo:rerun-if-changed={}", icon.display());
    }
}
