fn main() {
    for t in [
        "[log\n",
        "[log] x\n",
        "[]\n",
        "[log.]\n",
        "[log]\nb = 1\n[log.b]\n",
        "[[a]]\nx = 1\n[a]\n",
        "log = {a = 1, a = 2}\n",
        "log.level = 1\n[log]\n",
    ] {
        match t.parse::<toml_edit::DocumentMut>() {
            Ok(_) => println!("{t:?} => OK"),
            Err(e) => println!("{t:?} => {e:?}"),
        }
    }
}
