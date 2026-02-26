# create Working Folder
mkdir CryptoLab
cd CryptoLab

# Hashing - verify integrity
# Create a file
"Hello World." | Set-Content lab.txt

# Generate SHA-256 Hash
$firstHash = Get-FileHash .\lab.txt -Algorithm SHA256

# Modify and rehash
"Hello World!" | Set-Content lab.txt
$secondHash = Get-FileHash .\lab.txt -Algorithm SHA256

# Are the hash values equal?
$firstHash.Hash.Equals($secondHash.Hash) # No

# Create a copy of the test file
Copy-Item lab.txt lab_copy.txt
$firstHash = Get-FileHash .\lab.txt -Algorithm SHA256
$secondHash = Get-FileHash .\lab_copy.txt -Algorithm SHA256

# Are the hash values equal?
$firstHash.Hash.Equals($secondHash.Hash) # Yes

####################################################

# Symmetric encryption - AES
# Create secret file
"userid,password,smith123,badpassword,doe1,p@ssw0rd" | Set-Content creds.csv

$path = Join-Path (Get-Location) ""
$plaintext = [IO.File]::ReadAllBytes("$path\creds.csv”)

# Generate key and IV
$aes = [System.Security.Cryptography.Aes]::Create()
$aes.KeySize = 256
$aes.GenerateKey()
$aes.GenerateIV()

# Encrypt
$encryptor = $aes.CreateEncryptor()
$ms = New-Object IO.MemoryStream
$cs = New-Object Security.Cryptography.CryptoStream($ms, $encryptor, 'Write')
$cs.Write($plaintext, 0, $plaintext.Length)
$cs.FlushFinalBlock()

$cipher = $ms.ToArray()

# Write to disk
[IO.File]::WriteAllBytes("$path\secret.enc", $cipher)
[IO.File]::WriteAllBytes("$path\secret.key", $aes.Key)
[IO.File]::WriteAllBytes("$path\secret.iv",  $aes.IV)

# Confirm encryption
Get-Content .\secret.enc

# Read cipher, key, and IV from disk
$cipher = [IO.File]::ReadAllBytes("$path\secret.enc")
$key    = [IO.File]::ReadAllBytes("$path\secret.key")
$iv     = [IO.File]::ReadAllBytes("$path\secret.iv")

# Create AES decryptor
$aes = [System.Security.Cryptography.Aes]::Create()
$aes.Key = $key
$aes.IV  = $iv

# Decrypt
$decryptor = $aes.CreateDecryptor()
$ms = New-Object IO.MemoryStream
$cs = New-Object Security.Cryptography.CryptoStream($ms, $decryptor, 'Write')
$cs.Write($cipher, 0, $cipher.Length)
$cs.FlushFinalBlock()

# Get plaintext and write to disk
$plaintext = $ms.ToArray()
[IO.File]::WriteAllBytes("$path\secret.dec.csv", $plaintext)

# Is it readable?
Get-Content .\secret.dec.csv #Yes

####################################################

# Asymmetric encryption - RSA
# Generate RSA key pair
$rsa = [System.Security.Cryptography.RSA]::Create(2048)

# 7+ syntax - We're using legacy code though
# $private = $rsa.ExportRSAPrivateKey()
# $public  = $rsa.ExportRSAPublicKey()
# [IO.File]::WriteAllBytes("$path\private.key", $private)
# [IO.File]::WriteAllBytes("$path\public.key",  $public)

$private = $rsa.ExportParameters($true)
$public = $rsa.ExportParameters($false)

# We could convert to json and push these to disk, but that adds
# extra code, so keeping it simple and using the exported params that
# are in memory
#$privateJson = $private | ConvertTo-Json -Depth 5 
#$publicJson = $public | ConvertTo-Json -Depth 5 
#Set-Content "$path\private.json" $privateJson 
#Set-Content "$path\public.json" $publicJson

# Encrypt with Public Key
$data = [Text.Encoding]::UTF8.GetBytes("Confidential Order Data")
$rsaPub = [System.Security.Cryptography.RSA]::Create()
$rsaPub.ImportParameters($public)
$cipher = $rsaPub.Encrypt($data, [System.Security.Cryptography.RSAEncryptionPadding]::Pkcs1)

# Write cipher to disk
[IO.File]::WriteAllBytes("$path\rsa.enc", $cipher)

# Decrypt with Private Key
$rsaPriv = [System.Security.Cryptography.RSA]::Create()
$rsaPriv.ImportParameters($private)

$cipher = [IO.File]::ReadAllBytes("$path\rsa.enc")
$plain  = $rsaPriv.Decrypt($cipher, [System.Security.Cryptography.RSAEncryptionPadding]::Pkcs1)

# Is it readable?
[Text.Encoding]::UTF8.GetString($plain) #Yes

####################################################

# Digital signatures
# Sign Data
$data = [Text.Encoding]::UTF8.GetBytes("Approved Invoice")
$signature = $rsaPriv.SignData(
  $data,
  [Security.Cryptography.HashAlgorithmName]::SHA256,
  [Security.Cryptography.RSASignaturePadding]::Pkcs1
)

[IO.File]::WriteAllBytes("$path\signature.bin", $signature)

# Verify signature
$rsaPub.VerifyData(
  $data,
  $signature,
  [Security.Cryptography.HashAlgorithmName]::SHA256,
  [Security.Cryptography.RSASignaturePadding]::Pkcs1
)
# Should return True

# Modify data and verify again
$fakeData = [Text.Encoding]::UTF8.GetBytes("Denied Invoice")

$rsaPub.VerifyData(
  $fakeData,
  $signature,
  [Security.Cryptography.HashAlgorithmName]::SHA256,
  [Security.Cryptography.RSASignaturePadding]::Pkcs1
)
# Should return False

####################################################

# Inspect a TLS certificate
# Retrieve certificate
$hostName = "google.com"

$tcp = New-Object Net.Sockets.TcpClient($hostName, 443)
$ssl = New-Object Net.Security.SslStream($tcp.GetStream(), $false, ({ $true }))
$ssl.AuthenticateAsClient($hostName)

# Get certificate details
$cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 $ssl.RemoteCertificate

"Subject: " + $cert.Subject
"Issuer: " + $cert.Issuer
"Expires: " + $cert.NotAfter
"Signature Algorithm: " + $cert.SignatureAlgorithm.FriendlyName

$tcp.Close()
