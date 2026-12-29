DROP DATABASE IF EXISTS networks1;

CREATE DATABASE networks1;

USE networks1;

CREATE TABLE user_details (
    id INT PRIMARY KEY AUTO_INCREMENT,
    name VARCHAR(50),
    phone VARCHAR(10),
    email VARCHAR(50),
    password VARCHAR(50)
);