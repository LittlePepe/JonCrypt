
class ValidationManager:
    def __init__(self, vault):
        self.vault = vault

    def validate_vault(self, master_key: bytes):
        # Verificar existência do cofre
        if self.vault.repository.vault_exists():
            print("Cofre existente. Realizando desbloqueio...")
            recovered_dek = self.vault.unlock_vault(master_key)
        else:
            print("Nenhum cofre encontrado. Criando novo cofre...")
            recovered_dek = self.vault.create_vault(master_key)

        return recovered_dek 

    @staticmethod
    def get_masterkey():
        for count in range(3):
            master_key = input("Input a master key: ")

            if ValidationManager.validate_masterkey(master_key):
                return master_key.encode("utf-8")
            
            print(f'Weak Password, try again \n')


        raise ValueError("Maximum attemps reached")

    @staticmethod
    def validate_masterkey(master_key):
        
        caracteres = '!@#$%&'
  
        has_leight = len(master_key) >= 10
        has_caracter = any(char in caracteres for char in master_key)

        return has_leight and has_caracter