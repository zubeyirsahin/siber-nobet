using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace Siber_Nöbet
{
    class Program
    {
        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        static extern int SendARP(int destIp, int srcIp, byte[] mac, ref int macLen);

        static readonly string LogDosyasi = Path.Combine(AppContext.BaseDirectory, "siber_nobet.log");

        static void Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;
            Console.Title = "Siber Nöbet - Ağ Geçidi İzleme Aracı";
            Console.WriteLine("Siber Nöbet başlatıldı. Ağ geçidi (modem) kontrol ediliyor...\n");

            var (adaptorAdi, referansIp) = GatewayBilgisiBul();
            if (string.IsNullOrEmpty(referansIp))
            {
                Console.WriteLine("Hata: Aktif bir IPv4 ağ geçidi bulunamadı.");
                Console.ReadLine();
                return;
            }

            string? referansMac = MacAdresiBul(referansIp);
            if (string.IsNullOrEmpty(referansMac))
            {
                Console.WriteLine($"Hata: {referansIp} için MAC adresi alınamadı.");
                Console.ReadLine();
                return;
            }

            ReferansBilgisiniYazdir(adaptorAdi, referansIp, referansMac);
            IzlemeyiBaslat(adaptorAdi, referansIp, referansMac);
        }

        static void IzlemeyiBaslat(string adaptorAdi, string referansIp, string referansMac)
        {
            bool saldiriDurumu = false;
            bool ipDegisimUyarisi = false;
            string? gosterilen = null;

            while (true)
            {
                Thread.Sleep(5000);
                bool rBasildi = ROnayKontrol();

                var (guncelAdaptor, guncelIp) = GatewayBilgisiBul();
                if (string.IsNullOrEmpty(guncelIp))
                {
                    Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] Ağ bağlantısı şu an okunamıyor.");
                    continue;
                }

                // 1. Ağ geçidi IP'si değiştiyse otomatik güvenme, sarı uyarı ver ve onay bekle
                if (guncelIp != referansIp)
                {
                    string? yeniAgMac = MacAdresiBul(guncelIp);
                    string ipAnahtar = $"{guncelIp}|{yeniAgMac}";

                    if (!ipDegisimUyarisi)
                    {
                        Console.ForegroundColor = ConsoleColor.Yellow;
                        Console.WriteLine("\n=======================================================");
                        Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] UYARI: AĞ GEÇİDİ IP ADRESİ DEĞİŞTİ!");
                        Console.WriteLine($"Eski: {referansIp} ({adaptorAdi})");
                        Console.WriteLine($"Yeni: {guncelIp} ({guncelAdaptor}) | MAC: {yeniAgMac ?? "okunamadı"}");
                        Console.WriteLine("Farklı bir ağa geçtiyseniz R tuşuna basıp yeni ağı onaylayın.");
                        Console.WriteLine("=======================================================\n");
                        Console.ResetColor();
                        LogYaz($"IP DEĞİŞİMİ UYARISI: Eski={referansIp}, Yeni={guncelIp}, Adaptör={guncelAdaptor}, MAC={yeniAgMac ?? "okunamadı"}");
                        ipDegisimUyarisi = true;
                        saldiriDurumu = false;
                    }
                    else
                    {
                        Console.ForegroundColor = ConsoleColor.Yellow;
                        Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] IP değişimi sürüyor (Yeni IP: {guncelIp}, MAC: {yeniAgMac ?? "okunamadı"}). Onaylamak için R'ye bas.");
                        Console.ResetColor();
                    }

                    if (rBasildi && yeniAgMac != null && gosterilen == ipAnahtar)
                    {
                        adaptorAdi = guncelAdaptor;
                        referansIp = guncelIp;
                        referansMac = yeniAgMac;
                        ipDegisimUyarisi = false;
                        gosterilen = null;
                        Console.ForegroundColor = ConsoleColor.Cyan;
                        Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] Kullanıcı onayıyla yeni referans kaydedildi.");
                        Console.ResetColor();
                        ReferansBilgisiniYazdir(adaptorAdi, referansIp, referansMac);
                        LogYaz($"KULLANICI ONAYI (YENİ AĞ): Adaptör={adaptorAdi}, IP={referansIp}, MAC={referansMac}");
                    }
                    else
                    {
                        gosterilen = yeniAgMac != null ? ipAnahtar : null;
                    }
                    continue;
                }

                // Aynı IP'ye geri dönüldüyse IP değişim uyarısını temizle
                ipDegisimUyarisi = false;

                // 2. Aynı ağdaysak MAC adresini kontrol et
                string? guncelMac = MacAdresiBul(guncelIp);
                if (string.IsNullOrEmpty(guncelMac))
                {
                    Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] Modem MAC bilgisi şu an alınamadı.");
                    continue;
                }

                if (guncelMac == referansMac)
                {
                    gosterilen = null;

                    if (saldiriDurumu)
                    {
                        Console.ForegroundColor = ConsoleColor.Green;
                        Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] Ağ geçidi MAC adresi normale döndü ({guncelMac}).");
                        Console.ResetColor();
                        LogYaz($"NORMALE DÖNDÜ: IP={guncelIp}, MAC={guncelMac}");
                        saldiriDurumu = false;
                    }
                    else
                    {
                        Console.ForegroundColor = ConsoleColor.Gray;
                        Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] Ağ geçidi MAC'i değişmedi. ({guncelMac})");
                        Console.ResetColor();
                    }
                }
                else
                {
                    string macAnahtar = $"{guncelIp}|{guncelMac}";

                    if (!saldiriDurumu)
                    {
                        UyariVer(referansIp, referansMac, guncelMac);
                        saldiriDurumu = true;
                    }

                    Console.ForegroundColor = ConsoleColor.Red;
                    Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] UYARI sürüyor (MAC: {guncelMac}). " +
                                      "Bu ağ değişikliğinden eminsen R tuşuna bas.");
                    Console.ResetColor();

                    if (rBasildi && gosterilen == macAnahtar)
                    {
                        referansMac = guncelMac;
                        saldiriDurumu = false;
                        gosterilen = null;
                        Console.ForegroundColor = ConsoleColor.Green;
                        Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] Kullanıcı onayıyla yeni MAC referans alındı: {referansMac}");
                        Console.ResetColor();
                        LogYaz($"KULLANICI ONAYI (MAC): IP={guncelIp}, MAC={guncelMac}");
                    }
                    else
                    {
                        gosterilen = macAnahtar;
                    }
                }
            }
        }

        static bool ROnayKontrol()
        {
            bool onay = false;
            while (Console.KeyAvailable)
                onay |= Console.ReadKey(true).Key == ConsoleKey.R;
            return onay;
        }

        static void ReferansBilgisiniYazdir(string adaptorAdi, string ip, string mac)
        {
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine("[REFERANS KAYDEDİLDİ]");
            Console.WriteLine($"İzlenen Adaptör: {adaptorAdi}");
            Console.WriteLine($"Ağ Geçidi IP   : {ip}");
            Console.WriteLine($"Ağ Geçidi MAC  : {mac}");
            Console.ResetColor();
            Console.WriteLine("\nNot: Bu araç erken uyarı amaçlıdır; ilk açılışta ağda zaten saldırı varsa bu MAC hatalı referans olabilir.");
            Console.WriteLine("Her 5 saniyede bir kontrol ediliyor. Çıkmak için Ctrl+C.\n");
            LogYaz($"BAŞLADI: Adaptör={adaptorAdi}, IP={ip}, MAC={mac}");
        }

        static void UyariVer(string ip, string eskiMac, string yeniMac)
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine("\n=======================================================");
            Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] DİKKAT! AĞ GEÇİDİ MAC ADRESİ DEĞİŞTİ!");
            Console.WriteLine($"Ağ Geçidi IP: {ip}");
            Console.WriteLine($"Eski MAC    : {eskiMac}");
            Console.WriteLine($"Yeni MAC    : {yeniMac}");
            Console.WriteLine("ARP Spoofing şüphesi var. Şifre veya bankacılık işlemi yapmayın!");
            Console.WriteLine("=======================================================\n");
            Console.ResetColor();
            Console.Beep();

            LogYaz($"UYARI (MAC DEĞİŞTİ): IP={ip}, Eski={eskiMac}, Yeni={yeniMac}");
        }

        static void LogYaz(string mesaj)
        {
            try
            {
                string satir = $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss}] {mesaj}{Environment.NewLine}";
                File.AppendAllText(LogDosyasi, satir, Encoding.UTF8);
            }
            catch
            {
                // Log yazılamazsa programın çalışmasını durdurma
            }
        }

        static (string AdaptorAdi, string? Ip) GatewayBilgisiBul()
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.OperationalStatus == OperationalStatus.Up))
            {
                var gw = nic.GetIPProperties().GatewayAddresses
                    .Select(g => g.Address)
                    .FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork
                                         && !a.Equals(IPAddress.Any));
                if (gw != null)
                {
                    return (nic.Name, gw.ToString());
                }
            }
            return (string.Empty, null);
        }

        static string? MacAdresiBul(string ip)
        {
            byte[] mac = new byte[6];
            int len = mac.Length;
            int hedef = BitConverter.ToInt32(IPAddress.Parse(ip).GetAddressBytes(), 0);

            if (SendARP(hedef, 0, mac, ref len) != 0 || len != 6)
                return null;

            return BitConverter.ToString(mac).ToLower();
        }
    }
}