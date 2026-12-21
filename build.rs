fn main() {
    println!("cargo:rerun-if-changed=app.ico");
    // The requireAdministrator manifest + icon are embedded in release builds only,
    // so debug/test binaries stay runnable without elevation.
    let profile = std::env::var("PROFILE").unwrap_or_default();
    if profile == "release" && std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("app.ico");
        res.set("FileDescription", "BurrowRecover - Windows Data Recovery (NTFS / SSD TRIM)");
        res.set("ProductName", "BurrowRecover");
        res.set("OriginalFilename", "BurrowRecover.exe");
        res.set("LegalCopyright", "Open Source (MIT)");
        res.set_manifest(
            r#"
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="requireAdministrator" uiAccess="false" />
      </requestedPrivileges>
    </security>
  </trustInfo>
</assembly>
"#,
        );
        if let Err(e) = res.compile() {
            panic!("failed to compile Windows resources (icon): {e}");
        }
    }
}
