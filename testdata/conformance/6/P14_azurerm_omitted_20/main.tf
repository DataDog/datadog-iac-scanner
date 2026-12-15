# azurerm 4 plans unknown the disable_password_authentication a virtual
# machine omits.

resource "azurerm_linux_virtual_machine" "v" {
  name                  = "conf"
  location              = "westeurope"
  resource_group_name   = "conf"
  size                  = "Standard_B1s"
  admin_username        = "conf"
  admin_password        = "Conformance-1"
  network_interface_ids = ["/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/conf/providers/Microsoft.Network/networkInterfaces/conf"]
  os_disk {
    caching              = "ReadWrite"
    storage_account_type = "Standard_LRS"
  }
  source_image_reference {
    publisher = "Canonical"
    offer     = "ubuntu-24_04-lts"
    sku       = "server"
    version   = "latest"
  }
}
