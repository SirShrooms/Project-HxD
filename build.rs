// Build script: runs before the app is compiled.
// On Windows it embeds assets/icon.ico into the .exe, plus the name and
// version shown in Explorer's Properties > Details and in Task Manager.
// GPUI also uses the icon for the window's title bar.

fn main() {
    println!("cargo:rerun-if-changed=assets/icon.ico");

    // Check the *target* OS (build scripts always run on the build machine).
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut res = winresource::WindowsResource::new();
        // Resource ID 1, which is the one GPUI loads for the window icon.
        res.set_icon("assets/icon.ico");
        res.set("ProductName", "Project HxD");
        res.set("FileDescription", "Project HxD");
        res.set("OriginalFilename", "Project_HxD.exe");
        res.compile().expect("failed to embed the app icon");
    }
}
