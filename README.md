# ARES and Rotator 

## Description

Hello there! 
This is a bit of an uneasy situation which we are in right now. Our GroundStation is broken 
and the old system - ARES is trying to move it in the correct direction to establish a signal to 
the satellite. But there’s a catch, ARES was written in an ancient technology stack and nobody 
has access to source code anymore. Moreover, the link between the ARES and rotating device 
is broken as well. We found some communication logs between ARES `(10.42.0.33)` and the 
rotating device `(192.168.0.24)` before it broke down. 


Your task is to decode communication between ARES and Rotator, which is responsible for 
rotation of Ground Station. With the task you received a network capture file which contains 
communication between two. Read out instructions received from ARES, ideally outputting 
them onto the terminal screen received by a rotating device. Keep in mind that after 
establishing connection to the system, your code must be able to properly handshake with 
the old system. A recommended approach is to write a few tests which are able to “simulate” 
this network traffic (certain commands) and test that your program can act as a Rotator 
device decoding this data.


Feel free to use AI, make sure you state how you used it and with which model. Keep in mind 
that although AI is able to generate solutions quickly we are more interested in the way how 
you solved it, you are welcome to share your prompts as well. 


## Grading 
You can get 3p in total and 1 bonus point for the following:

- Usage of testing framework/library 1p 
- Correct handshake 1p 
- Parsing and Decoding logic 1p 
+ Wrapping it as a server component with Dockerfile 1p

### Follow up questions

- When might this code be useful? 
- How would you package your software for deployment in the Kubernetes environment?