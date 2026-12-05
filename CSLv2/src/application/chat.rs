use std::io::{self,Write};
use crate::transport::framing;
use crate::transport::tcp;


pub fn message() -> io::Result<()>{
    println!("Hello User!");
    let mut input = String::new();
    let host:&str = "127.0.0.1";
    let port:u16 = 8080;
    // Connect to the server;
    let mut stream = tcp::make_connection(host,port)?;
    
    while input.trim() != "exit"{
        input.clear();
        io::stdin()
        .read_line(&mut input)?;

        // Create a frame [payload-length(32)][message]
        let frame = framing::create_frame(input.trim());

        // Send the whole frame;
        stream.write_all(&frame)?;

    }
    Ok(())
}


