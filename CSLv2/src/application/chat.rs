use std::io::{self,Write};
use crate::transport::framing;
use crate::transport::tcp;


pub fn message() -> io::Result<()>{
    println!("Hello User!");
    let mut input = String::new();

    // Connect to the server;
    let mut stream = tcp::make_connection()?;
    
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


