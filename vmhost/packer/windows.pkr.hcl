# Windows test image for the Intune Packager "Linux VM host" runner.
# Use build.sh, it prepares the drivers, runs this template and imports the result into ip-vmhost.
#
# Unattended install (autounattend.xml), no WinRM/SSH: setup.ps1 runs at the first logon, installs the
# VirtIO drivers and the QEMU guest agent, turns Windows Update off and shuts the VM down. Packer waits
# for that shutdown. To watch: VNC on 127.0.0.1 (port in the Packer output), e.g. through an SSH tunnel.
packer {
  required_plugins {
    qemu = {
      source  = "github.com/hashicorp/qemu"
      version = ">= 1.1.0"
    }
  }
}

variable "iso_url" {
  type        = string
  description = "Windows ISO (path or URL). Evaluation media work: Windows 11 Enterprise Evaluation."
}
variable "iso_checksum" {
  type    = string
  default = "none"
}
variable "output_dir" { type = string }
variable "stage_dir" {
  type        = string
  description = "Folder with setup.ps1 and the VirtIO / guest agent MSIs (build.sh fills it)"
}
variable "variant" {
  type    = string
  default = "bare"
  validation {
    condition     = contains(["bare", "runtimes"], var.variant)
    error_message = "The variant must be bare or runtimes."
  }
}
variable "image_name" {
  type        = string
  default     = "Windows 11 Enterprise Evaluation"
  description = "Edition in install.wim (/IMAGE/NAME), e.g. Windows 11 Pro or Windows 11 Enterprise"
}
variable "product_key" {
  type    = string
  default = ""
}
variable "locale" {
  type    = string
  default = "en-US"
}
variable "timezone" {
  type    = string
  default = "UTC"
}
variable "tester_password" {
  type      = string
  sensitive = true
}
variable "ovmf_code" {
  type    = string
  default = "/usr/share/OVMF/OVMF_CODE_4M.fd"
}
variable "ovmf_vars" {
  type    = string
  default = "/usr/share/OVMF/OVMF_VARS_4M.fd"
}
variable "disk_size" {
  type    = string
  default = "64G"
}

source "qemu" "windows" {
  iso_url      = var.iso_url
  iso_checksum = var.iso_checksum

  output_directory = var.output_dir
  vm_name          = "disk.qcow2"
  format           = "qcow2"
  disk_size        = var.disk_size
  disk_interface   = "ide" # AHCI on q35, the same as the test VMs use (inbox driver)
  disk_compression = true
  disk_discard     = "unmap"
  net_device       = "virtio-net"

  machine_type = "q35"
  accelerator  = "kvm"
  cpu_model    = "host"
  cpus         = 4
  memory       = 6144

  efi_boot          = true
  efi_firmware_code = var.ovmf_code
  efi_firmware_vars = var.ovmf_vars

  cd_label = "IPRSETUP"
  cd_files = ["${var.stage_dir}/*"]
  cd_content = {
    "autounattend.xml" = templatefile("${path.root}/autounattend.xml.pkrtpl", {
      image_name      = var.image_name
      product_key     = var.product_key
      locale          = var.locale
      timezone        = var.timezone
      tester_password = var.tester_password
      variant         = var.variant
    })
  }

  # "Press any key to boot from CD or DVD"
  boot_wait    = "3s"
  boot_command = ["<spacebar><wait><spacebar><wait><spacebar><wait><spacebar>"]

  headless         = true
  vnc_bind_address = "127.0.0.1"
  communicator     = "none"
  shutdown_timeout = "3h"
}

build {
  sources = ["source.qemu.windows"]
}
