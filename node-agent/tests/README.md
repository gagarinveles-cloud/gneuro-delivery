# Тесты

```
python3 -m unittest discover -s tests -v
```

Всё локально, без сети. Сетевые вызовы замоканы через `opener`.
Живой тест HTTP-сервера поднимает `ThreadingHTTPServer` на 127.0.0.1 со случайным портом.
