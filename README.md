# CryptoLab
Ứng dụng Windows minh họa Playfair, RSA, DES và AES của nhóm 14, NT101.R11.

## Chạy ngay trên Windows 64-bit (x64)

**[Tải CryptoLabApp.exe](https://github.com/senicon/CryptoLab-NT101/releases/latest/download/CryptoLabApp.exe)**

Mở tệp vừa tải. Bản này đã tích hợp .NET. Chọn thuật toán trên thanh điều hướng, nạp ví dụ rồi chọn **Mã hóa** để xem kết quả và các bước tính. Ứng dụng hiển thị thông tin khóa phục vụ học tập, chỉ nên dùng dữ liệu mẫu.

## Tự biên dịch

Trên Windows có .NET 9 SDK, mở PowerShell tại thư mục chứa CryptoLab.sln và chạy

```powershell
dotnet build CryptoLab.sln -c Release
dotnet run --project src/CryptoLab.Wpf -c Release
```

Thư mục src/CryptoLab.Core chứa thuật toán và mô hình dữ liệu. Thư mục src/CryptoLab.Wpf chứa giao diện WPF.
