from art import tprint
import os

class ConsoleMenu:

    def __init__(self, credential_manager):
        self.credential = credential_manager

    @staticmethod
    def clear_screen():
        os.system("cls" if os.name == "nt" else "clear")


    def display_menu(self):

        self.clear_screen()
        self.display_banner()

        print("1. Consult")
        print("2. Register a new credential")
        print("3. Change the master key")
        print("4. Exit")

    def get_option(self):
        return input("Select an option: ")

    def option_menu(self):

        while True:
            self.display_menu()
            option = self.get_option()

            if not self.execute_option(option):
                break

        

    def execute_option(self, option: str):

        self.clear_screen()
        self.display_banner()

        if option == "1":
            return self.get_credential()

        elif option == "2":
            return self.add_credential()
             

        elif option == "3":
            print("Changing master key")

        elif option == "4":
            print("Exiting")
            return False

        else:
            print("Invalid option!")

        return True

    def get_credential(self):
        get_id = int(input("Set ID: "))
        credential = self.credential.get_credential(get_id)
        
        print(f'| ID: {credential.id} \n| Link: {credential.link} \n| Password: {credential.password} ')
        
        while True:
            set_back = input("Press e to back: ").lower()

            if set_back == "e":
                return True

            print("Invalide set")
        

    def add_credential(self):
        
        # Testar gravação de uma credencial
        link_input = input("Url Link: ")
        password_input = input("Password: ")

        self.credential.add_credential(link_input, password_input)
 
        print("Credential added successfully")

    @staticmethod
    def display_banner():
        tprint("Jon Look", font="small")
        print("============== JonLook ==============")

