from core.credential_manager import credentialManager
from core.validation_maneger import ValidationManager
from core.vault_maneger import VaultManager
from model.errors import VaultError
from storage.svault_repository import SvaultRepository
from ui.consolemenu import ConsoleMenu



class ApplicationManager:

    @staticmethod
    def start_vault():
        repository = SvaultRepository("data/joncrypt.svault")

        # Inicialização
        ConsoleMenu.display_banner()

        master_key = ValidationManager.get_masterkey()

        vault = VaultManager(repository)
        validation_vault = ValidationManager(vault)

        try:
            dek, header, payload = validation_vault.validate_vault(master_key)

        except VaultError as erro:
            print(f"Não foi possível abrir o cofre: {erro}")
            raise SystemExit(1)

        credential_manager = credentialManager(dek=dek, header=header, payload=payload, repository=repository)

        credential_session = ConsoleMenu(credential_manager)
        credential_session.option_menu()






    