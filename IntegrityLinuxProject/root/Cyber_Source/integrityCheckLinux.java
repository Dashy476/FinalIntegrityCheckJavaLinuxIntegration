package cyberPack;

/*
 * Name: Dashun Hollist
 * Created: 11/1/25
 * Description: 
 * Created a Java program that creates separate accounts for users to generate hash codes for their provided .txt file. 
 * Users can create and test the hash file at any time. This Project demonstrates the CyberSecurity rule of integrity.
 */

import java.io.File;
import java.io.FileWriter;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Scanner;

public class integrityCheckLinux {

	public static void main(String[] args) throws IOException, InterruptedException {
		Scanner input = new Scanner(System.in);
		String username = System.getProperty("user.name");
		boolean program = true;
		while (program) {
			System.out.println("Hash Tester"); //Interface
			System.out.println("**********");
			System.out.println("Enter 1 to Create a new hash, Enter 2 to test previous hash, Enter 3 to Exit");
			
			int menuOption = input.nextInt();
			input.nextLine();
			
			if(menuOption == 1) {
				newHash(username, input);
			}else if(menuOption == 2) {
				testHash(username, input);
			}else if(menuOption == 3) {
				program = false;
			}else {
				System.out.println("Invalid Input Please Try again");
			}
		}
		System.out.println("Thank You For Using The Hash Tester");
	}

	public static void newHash(String user, Scanner input) throws IOException, InterruptedException {
		System.out.println("*********");
		System.out.println("Please Provide the name of the file you would like to create a hash for, for example: 'myFile.txt', Your file should be located within your gome directory.");

		String fileName = input.nextLine();

		String home = System.getProperty("user.home");

		File pFile = new File(home, fileName);
		
		 File newFiletxt = new File(user + "Hash.txt");
			//Creates a file to store the specific users Hash
		
		File newFilegpg = new File(user + "Hash.gpg");
		Path newPathgpg = newFilegpg.toPath();

		if (pFile.exists() && pFile.isFile()) {
			System.out.println("File Found");
			Scanner read = new Scanner(pFile);
			String contents = "";

			while (read.hasNext()) {
				contents += read.next() + " ";
			}
			read.close();

			int hash = 7; // seed value
			int prime = 31; // small prime to reduce collisions

			for (int i = 0; i < contents.length(); i++) {
				char c = contents.charAt(i);
				hash = hash * prime + c; //Creates Hash number
			}

			hash ^= (hash >>> 16); //Mixes Hash bits

			String hex = Integer.toHexString(hash); //Converts to a Hex value which will ultimately be our finished hash String
			while (hex.length() < 8) {
				hex = "0" + hex;
			}

			
			if(newFilegpg.exists() && newFilegpg.isFile()) {
				File decryptedFile = new File("decryptedFile.txt");
				Path decryptPath = decryptedFile.toPath();
				
				String passphrase = System.getProperty("user.name");

			        ProcessBuilder pbdecrypt = new ProcessBuilder(
			                "gpg",
			                "--batch",
			                "--yes",
			                "--passphrase", passphrase,
			                "--output", decryptedFile.toString(),
			                "--decrypt",
			                newPathgpg.toString()
			        );

			        Process processdecrypt = pbdecrypt.start();
			        int exitCodeDecrypt = processdecrypt.waitFor();

			        if (exitCodeDecrypt != 0) {
			            throw new RuntimeException("GPG decryption failed with exit code " + exitCodeDecrypt);
			        }

			        System.out.println("Decryption complete. Decrypted file: " + decryptedFile);
					
					Scanner readHash = new Scanner(decryptedFile);
					boolean alreadyMade = false;
					//Checks If the Hash has already been made
					
					while (readHash.hasNext()) {
						String temp = readHash.next();

						if (fileName.equals(temp)) {
							alreadyMade = true;
						}
						readHash.next();
					}
					
					if (alreadyMade == false) {
						
						Path newPathtxt = newFiletxt.toPath();
						Files.setPosixFilePermissions(newPathtxt, PosixFilePermissions.fromString("rw-------"));

						FileWriter writer = new FileWriter(newFiletxt, true);
						writer.write(fileName + " " + hex + "\n");
						writer.close();

						 ProcessBuilder pbencrypt = new ProcessBuilder(
					                "gpg",
					                "--batch",
					                "--yes",
					                "--symmetric",
					                "--passphrase", user,   // replace with your key ID or email
					                "--output", newPathgpg.toString(),
					                newPathtxt.toString()
					        );

					        Process process = pbencrypt.start();
					        int exitCodeEncrypt = process.waitFor();

					        if (exitCodeEncrypt != 0) {
					            throw new RuntimeException("GPG encryption failed with exit code " + exitCodeEncrypt);
					        }

					        //Delete the plaintext
					        Files.delete(newPathtxt);

					        System.out.println("Encryption complete. Plaintext deleted. Encrypted file: " + newPathgpg);
						
						System.out.println("File Hash Saved");

						System.out.printf("File: %s%n", fileName);
						System.out.printf("Hash: %s%n", hex);
						System.out.println("");
					} else {
						System.out.printf("%s Already Exists within DataBase, You can only test this file now%n", fileName);
						System.out.println("");
					}
					readHash.close();
					Files.delete(decryptPath);
					
			}else {
				newFiletxt.createNewFile();
				Path newPathtxt = newFiletxt.toPath();
				Files.setPosixFilePermissions(newPathtxt, PosixFilePermissions.fromString("rw-------"));

				FileWriter writer = new FileWriter(newFiletxt, true);
				writer.write(fileName + " " + hex + "\n");
				writer.close();

				 ProcessBuilder pbencrypt = new ProcessBuilder(
			                "gpg",
			                "--batch",
			                "--yes",
			                "--symmetric",
			                "--passphrase", user,   // replace with your key ID or email
			                "--output", newPathgpg.toString(),
			                newPathtxt.toString()
			        );

			        Process process = pbencrypt.start();
			        int exitCodeEncrypt = process.waitFor();

			        if (exitCodeEncrypt != 0) {
			            throw new RuntimeException("GPG encryption failed with exit code " + exitCodeEncrypt);
			        }

			        //Delete the plaintext
			        Files.delete(newPathtxt);

			        System.out.println("Encryption complete. Plaintext deleted. Encrypted file: " + newPathgpg);
				
				System.out.println("File Hash Saved");

				System.out.printf("File: %s%n", fileName);
				System.out.printf("Hash: %s%n", hex);
				System.out.println("");
			}
			
		} else {
			System.out.println("File not found, Please make sure it exists in the 'Cyber' folder");
		}
	}

	public static void testHash(String user, Scanner input) throws IOException, InterruptedException { //Uses Same Algorithm as the Create Hash method and compares the old and current hash

		System.out.println("Please Replace your previous file, for example: 'myFile.txt' ");

		String fileName = input.nextLine();
		String home = System.getProperty("user.home");

		File pFile = new File(home, fileName);

		if (pFile.exists() && pFile.isFile()) {
			
				System.out.println("File Found");
				Scanner read = new Scanner(pFile);
				String contents = "";

				while (read.hasNext()) {
					contents += read.next() + " ";
				}
				read.close();

				int hash = 7; // seed value
				int prime = 31; // small prime to reduce collisions

				for (int i = 0; i < contents.length(); i++) {
					char c = contents.charAt(i);
					hash = hash * prime + c;
				}

				hash ^= (hash >>> 16);

				String hex = Integer.toHexString(hash);
				while (hex.length() < 8) {
					hex = "0" + hex;
				}
				
				
				File newFilegpg = new File(user + "Hash.gpg");
				if (newFilegpg.exists() && newFilegpg.isFile()) {
					File decryptedFile = new File("decryptedFile.txt");
					Path decryptPath = decryptedFile.toPath();
					
					
					Path newPathgpg = newFilegpg.toPath();
				
					String passphrase = System.getProperty("user.name");

			        ProcessBuilder pb = new ProcessBuilder(
			                "gpg",
			                "--batch",
			                "--yes",
			                "--passphrase", passphrase,
			                "--output", decryptedFile.toString(),
			                "--decrypt",
			                newPathgpg.toString()
			        );

			        Process process = pb.start();
			        int exitCodeDecrypt = process.waitFor();

			        if (exitCodeDecrypt != 0) {
			            throw new RuntimeException("GPG decryption failed with exit code " + exitCodeDecrypt);
			        }

			        System.out.println("Decryption complete. Decrypted file: " + decryptedFile);

				
				Scanner readHash = new Scanner(decryptedFile);
				String next = "";
				String pHash = "";

				while (readHash.hasNext()) {
					next = readHash.next();
					if (next.equals(fileName)) {
						pHash = readHash.next();
					} else {
						readHash.next();
					}
				}

				readHash.close();

				if (pHash.equals("")) {
					System.out.printf("Previous Hash has not been found for file name: %s", fileName);
				} else {
					if (!pHash.equals(hex)) {
						System.out.printf("File: %s%n", fileName);
						System.out.printf("Previous Hash: %s%n", pHash);
						System.out.printf("New Hash: %s%n", hex);
						System.out.println("File Integrity Compromised");
					} else {
						System.out.printf("File: %s%n", fileName);
						System.out.printf("Previous Hash: %s%n", pHash);
						System.out.printf("New Hash: %s%n", hex);
						System.out.println("File Integrity Confirmed");
					}

				}
				
				ProcessBuilder pbencrypt = new ProcessBuilder(
		                "gpg",
		                "--batch",
		                "--yes",
		                "--symmetric",
		                "--passphrase", user,   // replace with your key ID or email
		                "--output", newPathgpg.toString(),
		                decryptPath.toString()
		        );

		        Process processEncrypt = pbencrypt.start();
		        int exitCodeEncrypt = processEncrypt.waitFor();

		        if (exitCodeEncrypt != 0) {
		            throw new RuntimeException("GPG encryption failed with exit code " + exitCodeEncrypt);
		        }

		        //Delete the plaintext
		        Files.delete(decryptPath);

		        System.out.println("Encryption complete. Plaintext deleted. Encrypted file: " + newPathgpg);
				
			} else {
				System.out.println("GPG File does not exist, Please Create a Hash First");
			}
		} else {
			System.out.println("File not found, Please make sure it exists in your home directory");
		}
	}
}
