mod application;
mod transport;
mod tls;
mod identity;
use tls::policy::KXPOLICY::{PqOnly,PqPreferred,NoPQ};
use std::env;
use std::io;
use std::sync::{Arc, Mutex};


fn main() -> Result<(), Box<dyn std::error::Error>> {
    let store = Arc::new(Mutex::new(
        tls::host_state::HostStateStore::new()
    ));

    let host = "hybrid.test";
    let port = 8445;

    let policy_used = PqPreferred;
{
    println!("First connection");

    let (_connection, _stream,_handle) = tls::client::connect(
        host, port, policy_used, Arc::clone(&store)
    )?;

    {
        let store_guard = store.lock().unwrap();
        if let Some(record) = store_guard.get_state(host) {
            println!("State: {:?}", record.state);
        }
    }
}
{
    println!("Second connection — probe should start");

let probe_handle = {
    let (_connection, _stream, handle) =
        tls::client::connect(
            host,
            port,
            policy_used,
            Arc::clone(&store),
        )?;

    handle
};

// Foreground connection has now been dropped.

if let Some(handle) = probe_handle {
    println!("Waiting for hybrid probe...");

    match handle.join() {
        Ok(()) => println!("Probe thread completed"),
        Err(_) => println!("Probe thread panicked"),
    }
}

{
    let store_guard = store.lock().unwrap();

    if let Some(record) = store_guard.get_state(host) {
        println!("Final state: {:?}", record.state);
    }
}
}
    Ok(())
}