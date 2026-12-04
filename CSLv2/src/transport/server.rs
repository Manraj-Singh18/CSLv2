use std::net::TcpListener;
use std::io::Read;

pub fn start_server(){
    let listener = TcpListener::bind("127.0.0.1:8080")
        .expect("Failed to bind to address!");
    println!("Server listening on 127.0.0.1:8080");

    let (mut stream,address) = listener.accept()
        .expect("Failed to accept connection!");
    
    println!("Client connected: {address}");
    let mut buffer = [0u8;1024];
    let bytes_read = stream.read(&mut buffer)
        .expect("Failed to read buffer");
    println!("Recieved bytes: {bytes_read}");
    println!("Data: {:?}", &buffer[..bytes_read]);

}