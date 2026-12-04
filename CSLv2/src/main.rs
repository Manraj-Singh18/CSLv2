mod application;
mod transport;
use std::env;
use std::io;


fn main()-> io::Result<()>{
        let args: Vec<String> = env::args().collect();
        let mode = args.get(1);

        match mode.map(|s| s.as_str()) {
                Some("server") => {
                        transport::server::start_server()?
                }
                Some("client") => {
                        application::chat::message()?
                }
                _ => {
                        println!("Usage: cargo run -- [server|client]")
                }
        }
        Ok(())

}