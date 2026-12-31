/*
 * Membaca suhu dari sensor DHT22.
 * Sambungan: VCC ke 3V3, GND ke GND, DATA ke D4 (GPIO 4).
 * Pustaka: "DHT sensor library" dari Adafruit (Arduino IDE > Library Manager).
 * Buka Serial Monitor pada 115200 baud.
 */
#include <DHT.h>
#define DHTPIN 4
#define DHTTYPE DHT22
DHT dht(DHTPIN, DHTTYPE);

void setup() {
  Serial.begin(115200);
  dht.begin();
}

void loop() {
  delay(2000);                         // DHT22 hanya bisa dibaca sekali setiap 2 detik
  float suhu = dht.readTemperature();  // derajat Celsius
  if (isnan(suhu)) { Serial.println("Gagal membaca DHT22, periksa kabel."); return; }
  Serial.printf("Suhu: %.1f C\n", suhu);
}
