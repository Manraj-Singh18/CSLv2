use std::io::{self,Read};
use std::net::TcpStream;

pub fn make_connection(host: &str, port: u16) -> io::Result<TcpStream> {
    let address = format!("{host}:{port}");
    println!("Attempting TCP connection to {address}");

    let stream = TcpStream::connect(&address)?;

    println!("Connected to {:?}", stream.peer_addr()?);
    Ok(stream)
}

pub fn read_frame(stream: &mut TcpStream) -> io::Result<String>{
    
    // Read the header (payload-length)
    let mut header = [0u8;4];
    stream.read_exact(&mut header)?;
    let payload_len = u32::from_be_bytes(header) as usize;

    // Read the payload
    let mut payload = vec![0u8;payload_len];
    stream.read_exact(&mut payload)?;
    
    // Convert to string
    let text = String::from_utf8(payload)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

    Ok(text)

}