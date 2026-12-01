# Защищённый обмен между Алисой и Бобом
Моделирование ситуации, где Алиса отправляет время встречи, Боб читает сообщение и отвечает. Во всех трёх режимах сообщения зашифрованы. В `basic` участники не проверяют личность собеседника, в `signed` проверяют подписи при открытии сеанса, а в `strict` дополнительно проверяют порядок сообщений.


## Запуск проекта

```bash
uv sync
```

Выполнение всех сценариев

```bash
uv run python exchange.py
```


| Команда | Что увидим |
|---|---|
| `uv run python exchange.py --scenario normal` | Во всех режимах Боб читает «Встреча в 15:00». |
| `uv run python exchange.py --scenario foreign_key` | В `basic` Алиса принимает чужой ключ. В `signed` и `strict` проверка подписи останавливает сеанс. |
| `uv run python exchange.py --scenario duplicate` | В `basic` и `signed` Боб принимает копию сообщения второй раз. В `strict` он отклоняет её по номеру. |

Чтобы повторить 100 раз и сохранить таблицу в файл `results.csv`, выполните:

```bash
uv run python exchange.py --runs 100 --format csv > results.csv
```

Запуск тестов:

```bash
uv run python -m unittest -v
```
