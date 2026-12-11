mod application;
mod transport;
mod tls;
mod identity;
use tls::policy::KXPOLICY::{PqOnly,PqPreferred,NoPQ};
use std::env;
use std::io;
use std::sync::{Arc, Mutex};


fn main()-> Result<(), Box<dyn std::error::Error>>{
        // let args: Vec<String> = env::args().collect();
        // let mode = args.get(1);

        // match mode.map(|s| s.as_str()) {
        //         Some("server") => {
        //                 transport::server::start_server()?
        //         }
        //         Some("client") => {
        //                 application::chat::message()?
        //         }
        //         _ => {
        //                 println!("Usage: cargo run -- [server|client]")
        //         }
        // }
        // Ok(())
        let policy_used = PqPreferred;
        let store = Arc::new(Mutex::new(
                tls::host_state::HostStateStore::new()
        ));
        let host: &str = "www.google.com";
       
let store = Arc::new(Mutex::new(
    tls::host_state::HostStateStore::new()
));
let host = "classical.test";
let port = 8444;
let policy_used = PqPreferred;

let (_connection, _stream) = tls::client::connect(
    host,
    443,
    policy_used,
    Arc::clone(&store),
)?;
let store_guard = store.lock().unwrap();
if let Some(record) = store_guard.get_state(host) {
    println!("State: {:?}", record.state);
    println!("Time: {:?}", record.last_updated);
}
     Ok(())

}