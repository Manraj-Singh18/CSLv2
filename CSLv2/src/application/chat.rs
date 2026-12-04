use std::io::{self,Write};
use crate::transport::framing;

pub fn run(){
    println!("Hello User!");
    let mut input = String::new();
    
    while input.trim() != "exit"{
        input.clear();
        io::stdin()
        .read_line(&mut input)
        .expect("Failed to read the line!");
        let frame = framing::create_frame(input.trim());
        println!("Message: {:?}", frame);   
    }
}