use std::net::TcpListener;
use crate::transport::tcp;
use std::io;

pub fn start_server() -> io::Result<()>{
    let listener = TcpListener::bind("127.0.0.1:8080")
        .expect("Failed to bind to address!");
    println!("Server listening on 127.0.0.1:8080");

    let (mut stream,address) = listener.accept()?;

    println!("Client connected: {address}");

    loop{
    let message = tcp::read_frame(&mut stream)?;  
    if message.trim()=="exit"{
        println!("Good-Bye User!");
        break;
    } 
    println!("{message}");
    }
    Ok(())

}

