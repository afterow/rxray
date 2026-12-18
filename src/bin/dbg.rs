fn main() {
    for t in [
        "log = 1 2\n",
        "log = 1 \"x\"\n",
        "log = true false\n",
        "log = 1 [1]\n",
        "log = 1 {a = 1}\n",
        "log = 1 bob = 2\n",
        "log = 1 1.5\n",
        "log = 1 1979-05-27\n",
    ] {
        match t.parse::<toml_edit::DocumentMut>() {
            Ok(_) => println!("{t:?} => OK"),
            Err(e) => println!("{t:?} => {e:?}"),
        }
    }
}
