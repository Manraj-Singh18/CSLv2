mod application;
mod transport;
mod tls;
mod identity;
use std::env;
use std::io;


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

        let (connection, stream) = tls::client::connect_and_handshake("www.cloudflare.com", 443)?;

        println!("Protocol: {:?}", connection.protocol_version());
        println!(
        "Negotiated KX: {:?}",
        connection.negotiated_key_exchange_group().map(|g| g.name())
);    
        Ok(())

}