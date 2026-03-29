PROJECT HOMEWORK 1 

Analysis and Implementation of Password Cracking Methodologies **1\. Project Overview**   
The objective of this assignment is to explore the fundamental mechanisms of authentication  security. Students are required to develop a functional toolkit capable of executing two primary  types of cryptographic attacks: **Brute-Force** and **Dictionary Attacks**. Through this project,  you will analyze the computational complexity and trade-offs between exhaustive search and  heuristic-based cracking. 

**2\. Learning Objectives** 

• Understand the mathematical complexity of key-space exploration (O(C^L)). • Evaluate the efficiency of wordlist-based attacks versus exhaustive searches. • Gain hands-on experience with string manipulation and iterative algorithms. 

• Recognize the importance of password entropy and salt-based hashing in modern  security. 

**3\. Technical Requirements** 

• **Language:** Python 3.x, C++, or any others. 

• **Interface:** Command Line Interface (CLI). 

• **Input:** A target string (plaintext password) and a path to a dictionary file. 

**4\. Specific Tasks** 

Task A: The Dictionary Attack Module 

Implement an algorithm that attempts to verify the target password against a pre-defined list  of common credentials (wordlist). 

• **Functionality:** The program must iterate through each entry in a .txt file, stripping  whitespace and comparing it to the target. 

• **Efficiency:** Implement buffered reading (line-by-line) to handle large dictionary files  (e.g., 100MB+) without causing memory overflow. 

• Resoure: Password List (Link) and Link 2 

Task B: The Brute-Force Attack Module 

Develop an exhaustive search algorithm that generates every possible character combination. 

• **Character Set:** The attack should support at least lowercase letters (a-z) and digits  (0-9).  
• **Logic:** The algorithm must start at length 1 and incrementally increase the length until  the target is found or a user-defined max\_length is reached. 

• **Constraint:** Provide a real-time "Attempts per second" counter to track performance. • **User Constraints:** Allow the user to define the max\_length to prevent infinite  execution. 

Task C: Performance Benchmarking & Reporting 

• Compare the efficiency of both attacks across 5 test passwords of varying complexity. • **Metrics:** Record Time Elapsed (T), Total Attempts (N), and Success Status. 

Task D: Password Generation & Security Auditing 

• **Module 1: Secure Password Generator** Create a function to automatically generate  cryptographically secure passwords. 

o **Minimum Length:** 8 characters (user-configurable). 

o **Complexity Requirements:** Must include a mix of all 4 character sets: ▪ Lowercase letters (a-z) 

▪ Uppercase letters (A-Z) 

▪ Digits (0-0) 

▪ Special characters (\!@\#$%^&\*()\_+) 

o **Randomness:** Use a cryptographically secure library (e.g., secrets in Python)  rather than a pseudo-random generator. 

• **Module 2: Insecure Password Validator** Develop a module that flags a user inputted password as "Insecure" if it fails any of the following criteria: 

o Length is less than 8 characters. 

o Missing any of the 4 required character categories. 

o Found in a "Blacklist" of common passwords (e.g., 12345678, password,  qwerty). 

o Contains predictable patterns (e.g., repeated characters like aaaaa or sequences  like 121212). 

**Bonus Challenges (Extra Credit)** 

Bonus 1: Rule-Based Attack Enhancement 

Upgrade the Dictionary Attack by applying transformation rules to words in the list to catch  common user variations: 

• **L33t Speak:** Replace characters (e.g., 'o' with '0', 'e' with '3'). 

• **Suffix/Prefix:** Automatically append common years or symbols (e.g., admin →  admin2024\!). 

• **Capitalization:** Toggle case for the first letter or every other letter.  
Bonus 2: Hashed Password Cracking (MD5/SHA-256) 

In real-world systems, passwords are stored as hashes. Modify your tool to: 

• **Input:** A target Hash string instead of plaintext. 

• **Mechanism:** For every guess generated (by Brute-force or Dictionary), the program  must hash that guess and compare the resulting hash to the target. 

• **Algorithm Selection:** Allow the user to choose between MD5, SHA-1, or SHA-256. **5\. Submission Requirements** Students must submit a compressed folder (.zip) containing:   
1\. **Source Code:** Well-documented code with comments explaining the logic. 2\. **Sample Dictionary:** The passwords.txt used for testing. 

3\. **Project Report (PDF):** A formal 2-3 page document including: 

a. A brief explanation of the algorithms used. 

b. A comparison table of the performance metrics collected. 

c. **Critical Analysis:** Why is the Dictionary attack faster for common words, but  less reliable for random strings? Explain the "Exponential Explosion"  

observed in Brute-Force. 

**6\. Evaluation Criteria**

| Criteria  | Weight  | Description |
| :---- | :---- | :---- |
| **Functionality**  | 40% | Code runs without errors  and correctly identifies  target passwords. |
| **Algorithm Logic**  | 30% | Correct implementation of  loops/recursion and file I/O  handling. |
| **Analysis**  | 20% | Quality of the comparison  report and depth of technical  insight. |
| **Code Quality**  | 10% | Clean, readable code with  appropriate naming   conventions. |

