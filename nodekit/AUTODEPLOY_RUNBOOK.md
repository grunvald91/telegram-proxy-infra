# MNEBYVPN: единый регламент авторазвёртывания нового узла

Актуализация: 30.11.2026 (МСК). Назначение: сохранить успешные решения FI217/DE89/RU188 и использовать существующий Nodekit Fleet как основу единого сценария, не повторяя отдельные ручные эксперименты. Это регламент и план интеграции, а не свидетельство того, что новый универсальный production workflow уже существует. Секреты, клиентские идентификаторы и реальные приватные ключи не включены.

## 1. Каноническая архитектура

- RU188 — единственный существующий контроллер: PostgreSQL, сайт, бот, подписки, подписанные разрешения узлам, выдача и отзыв. Не создавать второй контроллер и не копировать его закрытые ключи.
- Роль ingress (приём трафика) отделена от egress (зарубежного выхода). Один ingress может обслуживать несколько зарубежных узлов; у одного egress может быть несколько ingress. Это целевой контракт; текущее полное обобщение маршрутов ещё требуется.
- Новый зарубежный узел имеет три независимо проверяемых продукта: VPN, персональный Smart DNS, Telegram WEB-прокси. Тип VPN определяется утверждённым профилем узла. FI: AmneziaWG; действующий DE WebSocket не заменять без отдельной миграции. Межсерверный транспорт — AmneziaWG, не обычный WireGuard. IPv4; IPv6 не внедрять.
- Telegram: целевой пользовательский продукт WEB-прокси, а не MTProxy/Telemt. Допустимость внутреннего backend существующей WEB-архитектуры определяется фактической реализацией; не выставлять отдельный MTProxy клиенту. Наличие старого telemt-stage в Fleet не означает, что он нужен для будущего WEB-развёртывания.
- Один аккаунт и существующее право доступа; региональные подключения и DNS-профили добавляются к нему. Для Smart DNS квота общая DE/FI, не создавать отдельный оплаченный пакет на страну. Рекомендация пользователю — одинаковая страна всех трёх технологий.
- Разделять установку компонентов, тестовый data plane, публикацию клиентского профиля и коммерческую активацию.

## 2. Реестр положительных результатов и повторно используемых модулей

Статус **LIVE** означает, что в данном аудите проверен конкретный завершившийся success live job; это историческое подтверждение на момент запуска, не гарантия текущей доступности. Статус **MERGED** — решение принято в main; не означает проверенный production. Не переносить фиктивные разрешения или исторический результат canary в новую ноду.

| Компонент | Сохраняемый результат | Доказательство |
|---|---|---|
| Fleet | Инвентарь страны, безопасная валидация, единый auto bootstrap/certificate/canary/inspect, dispatch и push изменённой записи | MERGED [#234](https://github.com/grunvald91/telegram-proxy-infra/pull/234), [#273](https://github.com/grunvald91/telegram-proxy-infra/pull/273), [Fleet contract](FLEET_BOOTSTRAP.md), [workflow](../.github/workflows/nodekit-fleet-bootstrap.yml) |
| SSH trust | Постоянная фиксация host key на RU188, строгий SSH, отдельные credentials страны, запрет тихой смены ключа/IP; публичный обмен Ed25519 | MERGED [#274](https://github.com/grunvald91/telegram-proxy-infra/pull/274), [#277](https://github.com/grunvald91/telegram-proxy-infra/pull/277), [fleet_host_trust.py](fleet_host_trust.py). TOFU не равен независимой аттестации первого контакта. |
| Подготовка | Идемпотентный stage → identity → components → VPN-stage; SHA-256 бинарников, пустая конфигурация, неизменяемый manifest | MERGED [provision_node.py](provision_node.py), [#222](https://github.com/grunvald91/telegram-proxy-infra/pull/222), [#226](https://github.com/grunvald91/telegram-proxy-infra/pull/226) |
| AWG | Подписанные leases, монотонные revisions, watchdog, expiry/revoke, fail-closed, подписанные APPLIED receipts | MERGED [#235](https://github.com/grunvald91/telegram-proxy-infra/pull/235), [#337](https://github.com/grunvald91/telegram-proxy-infra/pull/337) |
| AWG внешний E2E | Реальное подписанное разрешение → handshake → HTTPS egress → подписанный revoke → свежая запись пула; offline и live-fi success | LIVE [44736187811](https://github.com/grunvald91/telegram-proxy-infra/actions/runs/44736187811), [#391](https://github.com/grunvald91/telegram-proxy-infra/pull/391) |
| AWG постоянный runtime | Согласованный systemd lifecycle, watchdog, scoped NAT; подключение к одному существующему RU188 worker | MERGED [#388](https://github.com/grunvald91/telegram-proxy-infra/pull/388), [#389](https://github.com/grunvald91/telegram-proxy-infra/pull/389) |
| Интеграция подписок | Проверенная миграция 0138 на RU188; автоматическая постановка существующих подписок в очередь; публикация после свежего proof | LIVE [44758673669](https://github.com/grunvald91/telegram-proxy-infra/actions/runs/44758673669); MERGED [#409](https://github.com/grunvald91/telegram-proxy-infra/pull/409), [#392](https://github.com/grunvald91/telegram-proxy-infra/pull/392), [Mnebyvpn #196](https://github.com/grunvald91/Mnebyvpn/pull/196), [#206](https://github.com/grunvald91/Mnebyvpn/pull/206) |
| TLS | ACME базового имени и renew hook; для персонального DNS — отдельный корректный wildcard страны, DNS-01, проверка SAN, CA, пары ключ/сертификат | MERGED [#228](https://github.com/grunvald91/telegram-proxy-infra/pull/228), [#522](https://github.com/grunvald91/telegram-proxy-infra/pull/522) |
| Smart DNS runtime | Корректный приватный региональный runtime, проверка контракта отката | LIVE [45708313799](https://github.com/grunvald91/telegram-proxy-infra/actions/runs/45708313799) |
| Smart DNS HTTPS egress | Установленный guard до внешней публикации | LIVE [45591348506](https://github.com/grunvald91/telegram-proxy-infra/actions/runs/45591348506), [#519](https://github.com/grunvald91/telegram-proxy-infra/pull/519) |
| Публичный DoT | TCP/853 через ограниченный relay, strict TLS, закрытый meter и отклонение неизвестного профиля до открытия клиентской выдачи | MERGED [#520](https://github.com/grunvald91/telegram-proxy-infra/pull/520), [#526](https://github.com/grunvald91/telegram-proxy-infra/pull/526) |
| Общая квота | Два настоящих внешних CA-verified DoT профиля, обычные вопросы, общий лимит, FI A routing, отзыв, cleanup временной учётной записи и gates | LIVE [45788121183](https://github.com/grunvald91/telegram-proxy-infra/actions/runs/45788121183), [#533](https://github.com/grunvald91/telegram-proxy-infra/pull/533) |
| Региональная выдача DNS | Существующий бот, тот же entitlement, раздельные профили DE/FI; gate последним, rollback только изменённого компонента | MERGED [#536](https://github.com/grunvald91/telegram-proxy-infra/pull/536), [#538](https://github.com/grunvald91/telegram-proxy-infra/pull/538), [Mnebyvpn #284](https://github.com/grunvald91/Mnebyvpn/pull/284), [#285](https://github.com/grunvald91/Mnebyvpn/pull/285) |
| Общие DNS-маршруты | Успешная проверка активных служб DE и выпуск exact Flow route, без рестарта VPN | LIVE [46242621453](https://github.com/grunvald91/telegram-proxy-infra/actions/runs/46242621453), [46242881321](https://github.com/grunvald91/telegram-proxy-infra/actions/runs/46242881321); MERGED [#558](https://github.com/grunvald91/telegram-proxy-infra/pull/558), [#560](https://github.com/grunvald91/telegram-proxy-infra/pull/560) |
| Telegram WEB | Read-only inventory RU/FI успешно выполнен. Переиспользуемая постановка DE бинарников на отдельную staging-директорию FI, проверка ELF/хешей, изолированное тестирование конфигурации и WEB readiness | LIVE audit [46228818901](https://github.com/grunvald91/telegram-proxy-infra/actions/runs/46228818901) подтверждает инвентаризацию, не доступность Telegram. MERGED [#551](https://github.com/grunvald91/telegram-proxy-infra/pull/551), [#552](https://github.com/grunvald91/telegram-proxy-infra/pull/552), [#553](https://github.com/grunvald91/telegram-proxy-infra/pull/553), [#554](https://github.com/grunvald91/telegram-proxy-infra/pull/554). Полный FI WEB E2E не подтверждён. |
| Повторные проверки | Отдельный recurring AWG proof, восстановление существующего стека без перевыпуска ключей, проверка фактического DNS runtime вместо legacy origin | MERGED [#418](https://github.com/grunvald91/telegram-proxy-infra/pull/418), [#546](https://github.com/grunvald91/telegram-proxy-infra/pull/546), [#548](https://github.com/grunvald91/telegram-proxy-infra/pull/548) |

## 3. Один сценарий подготовки и ввода в эксплуатацию

Использовать существующий Fleet workflow и его инвентарь как основу; новый слой лишь связывает готовые шаги и их доказательства. Названия этапов ниже — целевой интерфейс оркестратора, не существующие значения phase.

| Этап | Действие | Условие перехода |
|---|---|---|
| 00 ADMISSION | Получить VPS, утверждённый node_id, страну, роли ingress/egress, IPv4, параметры ОС и отдельные SSH credentials; DNS-записи формируются автоматически из утверждённого inventory. Проверить отсутствие конфликта с рабочими узлами; approved inventory в main | Доверенная идентификация, доступ SSH, корректный spec; бюджет покупки отдельно |
| 10 BOOTSTRAP | Fleet auto: preflight, identity, проверенные зависимости, manifest, pinned binaries, пустые конфигурации | Идемпотентное повторение не создаёт новых ключей; нет клиентов, порты и архитектура допустимы |
| 20 TLS | Автоматически согласовать A и wildcard A через DNS API, проверить authoritative DNS, выполнить ACME DNS-01 wildcard; установить renew hook (см. раздел 7) | Строгая проверка SAN/CA/ключа, срок и renew; отсутствие влияния на действующие сертификаты |
| 30 ENROLL | Закрепить публичные идентичности, scoped SSH, одноразовое enrollment и проверку signed challenge; зарегистрировать узел в STAGED на RU188 | Подписи проверены, каноническая БД/роль и идентичность неизменны |
| 40 TRANSPORT | Подготовить AMNEZIAWG межсерверный транспорт для нужных ролей. Проверить из независимых точек устройство/runner → ingress → egress, обратный маршрут, MTU и потерю пакетов без изменения рабочего DE | Двусторонняя связность и внешний HTTPS; маршрут соответствует фактическим ролям, а не имени unit |
| 50 VPN | Установить целевой VPN, watchdog/expiry, выдать временное подписанное разрешение, выполнить независимые handshake/HTTPS и revoke | Свежие signed ACK и внешний egress; синтетический доступ удалён, существующие подписки неизменны |
| 60 SMART_DNS | Существующие signed publisher/meter; тот же entitlement bucket; генерировать DNS и HTTPS/SNI настройки из единого каталога; закрытый gate, проверенный TLS, неизвестный профиль отклонён; проверить общий лимит и revoke | Внешние реальные DoT и HTTPS пробы, совпадение ответа/маршрута с политикой, квота и cleanup |
| 70 TELEGRAM_WEB | Переиспользовать действующую WEB-архитектуру с конфигурацией по ролям и закреплённой версией артефактов. Изолированная подготовка, health/stats, ingress→egress и реальная проверка Telegram-клиентом | Подтверждён внешний WEB-трафик, а не просто открытый TCP; нет клиентского MTProxy |
| 80 PUBLICATION | Добавить только проверенные региональные возможности в существующий каталог RU188, сайт и бот. Использовать текущий механизм подписок, Apple-профили, DoT и ссылки WEB-прокси; публикация флага последней | Отдельные gates VPN/DNS/WEB, реальная выдача и отзыв. Статус полного 3-в-1 только при успехе всех трёх |
| 90 VERIFY | Независимый post-deploy smoke, повторная выдача/продление/отзыв синтетического доступа, проверка рабочих DE/FI, наблюдаемость | Подтверждённое здоровье после развёртывания; сохранён отчёт с commit/run/временем |

Установка компонентов и локальные проверки могут идти параллельно при независимости, однако mutation одного узла/сервиса сериализуется; общий реестр контроллера меняется транзакционно. Не перезапускать весь стек при повторе одного этапа. Не менять прежние подписки, если добавление нового региона остановилось. Для всех новых регионов сохранять текущую каноническую БД и ключи RU188.

## 4. Необходимый и достаточный контракт автоматизации

1. **Инвентарь**. Существующий `nodekit/fleet/<cc>.json` и `fleet_plan.py`; добавить схему ролей и логическую связь ingress/egress совместимо с уже развёрнутыми v1 manifests. Не перезаписывать старые manifests.
2. **Один запуск**. Использовать `nodekit-fleet-bootstrap.yml` как проверенную подготовительную часть. Целевой wrapper запускает подготовку, enrollment и отдельные service modules последовательно; утверждённый workflow на main, не произвольные команды из webhook. PR — только offline; approved live target — после зелёного CI.
3. **Одна запись состояния на узел**, с независимыми VPN/DNS/WEB статусами. Повторяемые шаги проверяют фактическое состояние и pinned source; если оно совпадает, пропускают установку. При расхождении остановить и потребовать отдельного review; не пересоздавать identity или оплаченный доступ.
4. **Защита**. Отдельный per-node credential, strict host checking, по возможности provider-attested первый ключ (действующий TOFU требует осознанного принятия), подпись на RU188, минимальные DB-права, отсутствие секретов в логах/артефактах. Root — только для ограниченных этапов установки; сервисы под ограниченными пользователями. Изменение host key/IP — отдельная операция, не автоматическое принятие.
5. **Откат**. Сохранение состояния перед изменением, временные правила и тестовые клиенты с независимым TTL cleanup на сервере; при отказе откатить только созданные на этом этапе изменения. При неопределённом исходе остановиться и прочитать фактическое состояние. Не отключать рабочие другие продукты.
6. **Доказательства**. JSON без секретов: node_id, регион, commit SHA, этап, status, timestamps, fingerprints публичных артефактов, результат local/external probe, signed ACK status, cleanup result, GitHub run URL. История успеха не переносится на новый узел и не подменяет свежий proof.
7. **Проверять действующие службы**. DE Xray — дочерний процесс реального provisioner, проверять healthz; Python helper — читаемый root-owned файл, запуск через Python, не требовать exec-bit. DoT — проверять именно текущий country runtime и внешний TLS/853 отдельно. У AWG — правильная служба, интерфейс, handshake, внешний HTTPS, expiry; отдельно от межсерверного канала.
8. **Автовосстановление**. Повторять только временные transport errors ограниченное число раз; подпись, identity, сертификат, конфликт портов, квота или mismatch — стоп. Мониторинг отдельно от деплоя; не создавать новую частую автоматизацию, пока не проверены существующие задания.

## 5. Приоритет доработок

- P0: проверить актуальный live AWG/Smart DNS и WEB для FI с независимыми пробами; не считать FI здоровым по историческому run. WEB не публиковать до полного приложения E2E.
- P1: выделить общие параметры страны, узла, ролей и путей из существующих FI-специфичных release scripts; сначала тестовые fixtures и staged VPS. Сохранить existing Fleet, RU188 signer/DB и entitlement lifecycle.
- P2: связать bootstrap, TLS, enrollment, VPN, DNS и WEB в один resumable wrapper с отчётами и per-product gates. Исключить обязательное Telemt staging из нового профиля WEB, не удаляя существующую legacy совместимость без отдельного review.
- P3: интегрировать существующие сайт/бот и публикацию, выполнить чистое end-to-end развёртывание на новом утверждённом VPS и повторный запуск без изменений.
- P1-DNS (обязательный, до общего wrapper): API-управляемая авторитетная зона, автоматическая сверка A/wildcard A, DNS-01 и renew без ручного ввода записей (раздел 7).
- P4 (отдельный scope): API провайдера VPS, выдача SSH credentials, бюджетные лимиты. Приобретение и первоначальные credentials могут оставаться предусловиями; ручное добавление DNS-записей после однократного подключения DNS API не допускается.

## 6. Definition of Done для универсального автодеплоя

На чистом новом согласованном VPS одна операция автоматически создаёт требуемые DNS-записи и сертификаты без ручного ввода A/TXT, проходит все необходимые этапы, выдаёт проверенный региональный VPN/DNS/WEB из существующего аккаунта, реально обслуживает внешний тестовый трафик, отзывает доступ и очищает canary. Повтор запуска не создаёт дубли, не заменяет ключи, не сбрасывает срок/квоту и не перезапускает неизменённые рабочие службы. Отказ любого этапа не открывает соответствующий gate и не влияет на другие узлы. Сайт и бот показывают только реально доступные проверенные возможности. Успешный CI отдельно от deployment, live E2E отдельно от установки.

Документ не запускает workflow на production и не меняет сеть, firewall, подписки или credentials. Для старых FI-specific scripts и старого Fleet docs этот регламент фиксирует направление дальнейшей унификации; он не утверждает, что они уже параметризованы.

## 7. DNS-as-code и автоматические сертификаты — обязательный этап

### 7.1 Выбор источника управления

Историческая зона обслуживается Jino: существующие проверки [#37](https://github.com/grunvald91/telegram-proxy-infra/pull/37), [#494](https://github.com/grunvald91/telegram-proxy-infra/pull/494), [#522](https://github.com/grunvald91/telegram-proxy-infra/pull/522) подтверждают зависимость от ручной публикации TXT и последующую авторитетную проверку. В официальной [справке Jino](https://jino.ru/spravka/domains/) описана панель DNS, но доступный документированный API записи RRsets не подтверждён. Не использовать пароль от панели, имитацию кликов или недокументированные endpoints как production-контракт.

Первый выбор — сохранить Jino, если поддержка подтвердит поддерживаемый API для чтения/создания/точечного удаления A, wildcard A, TXT и ограниченные credentials. Иначе один раз перенести **только авторитетное DNS-обслуживание** всей зоны mnebyvpn.site к провайдеру с официальным API, оставив регистрацию у Jino и сохранив все текущие имена. Кандидаты: [Yandex Cloud DNS](https://yandex.cloud/ru/docs/dns/api-ref/DnsZone/updateRecordSets) (строгое изменение RRsets, отдельно проверить расходы, доступность аккаунта и авторитетных серверов), [Cloudflare DNS](https://developers.cloudflare.com/dns/zone-setups/) (full DNS-only setup; не использовать HTTP-проксирование для VPN/DoT/WEB, API [records](https://developers.cloudflare.com/api/resources/dns/subresources/records/methods/create/)). Выбор провайдера и смена NS требуют отдельного согласования; не считать интеграцию подключённой. Предпочтение провайдеру, чьи авторитетные NS и API доступны из RU188 и внешних сетей, с минимальными правами и предсказуемой стоимостью.

Вариант делегирования CNAME/NS только _acme-challenge, поддерживаемый [Let's Encrypt](https://letsencrypt.org/docs/challenge-types/), автоматизирует выпуск сертификата, но сам по себе не автоматизирует A-записи для новых стран. Не выдавать его за полную автоматизацию. Не менять схему клиентских имён ради удобства DNS.

### 7.2 Однократная безопасная миграция при необходимости

- Получить полный экспорт текущей зоны из панели или поддерживаемого API, а не реконструировать зону по известным A-записям. Сохранить MX, TXT (SPF/DKIM/DMARC/верификация), CAA, A/CNAME, wildcard и делегирования; не копировать служебные SOA/NS/DNSKEY как обычные RRsets.
- Импортировать в новую зону без смены NS, сравнить все пользовательские RRsets и ответы на новых авторитетных NS. Учесть DNSSEC/DS: отдельный корректный rollover или снятие старого DS с ожиданием TTL до смены NS, если применимо. Не создавать период SERVFAIL.
- Проверить сайт, почтовые и региональные имена, wildcard, TLS и DoT, доступность NS из РФ и за рубежом. Сохранить исходную зону на время перехода, план отката NS/DS, запрет удаления старой зоны до завершения проверки и истечения релевантных TTL. Смену NS выполнить только отдельным согласованным действием.
- Выпустить отдельную учётную запись/токен минимальных прав на нужную зону, хранить в защищённом окружении RU188 или GitHub Actions; не раздавать полномочия редактировать всю зону каждому VPS.

### 7.3 Автоматический DNS reconciler

Источник истины — утверждённый fleet inventory; роль ingress/egress и адрес конкретного сервиса определяют целевой A, не произвольный IP из dispatch. Для страны xx (пример имён, не live конфигурация):

| RRset | Значение |
|---|---|
| xx.mnebyvpn.site A | IPv4 утверждённого endpoint из inventory |
| *.xx.mnebyvpn.site A | IPv4 утверждённого endpoint персонального DoT; может отличаться от VPN endpoint |
| _acme-challenge.xx.mnebyvpn.site TXT | Временный набор ACME challenge values; при сертификате xx + *.xx сохранить оба значения до завершения соответствующих challenge |
| Дополнительные A/CNAME | Только если явно предусмотрены утверждённой архитектурой сервиса |

Персональные имена формата <12 символов>.xx.mnebyvpn.site разрешаются wildcard; не создавать DNS-запись для каждого клиента, авторизация остаётся на runtime. Не создавать AAAA. Для Cloudflare все создаваемые сетевые endpoint records DNS-only (proxied=false). Никаких автоматических изменений MX, произвольных TXT, корневого A, записей действующих регионов или NS/DS.

Контракт adapter: list/read → plan → guarded apply → authoritative verify → guarded rollback. Использовать read-before-write, точные RRsets, ограниченный timeout, сериализацию DNS mutations и сравнение состояния перед изменением. Существующий совпадающий RRset — NOOP; существующий конфликтующий или не принадлежащий этому deployment — STOP. При timeout повторно читать фактическое состояние, а не создавать дубли. Удалять только точное значение TXT, созданное текущим ACME order, не весь RRset; rollback A только при подтверждённом владении и неизменившемся состоянии после записи. Отдельный audit receipt без секретов и персональных DNS-имён.

После apply опрашивать **все текущие авторитетные NS**, определённые из проверенного делегирования, и независимые рекурсивные резолверы. Не считать HTTP 200 от API распространением DNS. Ограниченное ожидание с backoff; при неготовности оставить задачу WAIT_DNS и возобновить её, не пересоздавать challenge/ключи и не публиковать клиентские ссылки. Истечение ACME order требует контролируемого нового order и очистки собственного устаревшего TXT.

### 7.4 Автоматический ACME lifecycle

Использовать официальный поддерживаемый DNS plugin выбранного провайдера или минимальный проверенный ACME hook к центральному DNS adapter. Выпуск сертификатов xx.mnebyvpn.site и *.xx.mnebyvpn.site по DNS-01 с отдельным staging тестом перед production. Генерация приватного TLS ключа на целевом узле; DNS API credentials на узел не копировать — запросы challenge передаются ограниченному центральному посреднику, если выбран этот вариант. Проверить пару ключ/сертификат, SAN обоих имён, цепочку CA и срок; атомарно заменить файлы только соответствующего сервиса, выполнить reload, внешний strict TLS/853 и HTTPS smoke, при отказе восстановить предыдущую пару. Продление через существующий timer/renew hook, без ручного TXT; проверять срок и ошибки renew, не запускать дублирующие cron.

### 7.5 Приёмка

1. Offline: mock API tests (A/wildcard, NOOP, conflict, multiple TXT, exact cleanup, auth denied, timeout ambiguity, rollback ownership, DNS propagation, отсутствие AAAA и изменений чужой зоны).
2. Проверить выбранный DNS API реальным ограниченным тестом на отдельно утверждённом временном имени, подтвердить authoritative responses, затем очистить его.
3. Пройти staging ACME DNS-01 и renew без ручных действий, затем production на новом узле, проверить сертификат и real DoT.
4. Повторный полный запуск без изменений не создаёт лишних записей, не перевыпускает действующий сертификат без необходимости, не нарушает DE/FI.
5. Ввод новой страны требует только inventory и исходного доступа VPS, **никаких ручных A, wildcard A, TXT, кнопок в DNS-панели или ручного запуска продления**.

Статус: контракт добавлен; DNS provider credentials, выбор провайдера, рабочий adapter и его live-проверки ещё не подтверждены. Никаких DNS mutations/NS switch не выполнено.

## 8. Уроки реальных развёртываний и входной контракт (сверка истории 17–29 ноября)

Восстановлено из доступных диалогов «Авторазвёртывание сервера», «Авторазвертывание серверов» (17–18.11), «продолжение авторазвертывания FI217» (20.11), обсуждений FI DNS (24–26.11), диагностики VPN/WEB (27–29.11). Это выборка, не полный экспорт всех сообщений; утверждения о production проверяются по Actions/репозиторию, а не по словам в чате. Не переносить старые success в текущее состояние.

### 8.1 Что потребуется от владельца при подключении нового VPS

| Данные | Кто задаёт / как хранится |
|---|---|
| IPv4 VPS, страна фактического выхода, согласие на установку | Владелец/провайдер; reviewed inventory, не payload произвольного webhook |
| SSH-пользователь и начальный credential (предпочтительно ключ), SSH host identity | Защищённое окружение конкретной ноды, не Git/чат; независимо подтверждённый host key предпочтителен |
| Роль ingress / egress / combined, регион и сервисы | Inventory; по умолчанию не вмешиваться в существующие узлы |
| ОС, архитектура, ресурсы, свободные порты, time sync, маршруты, firewall и исходящая связность | Автоматический read-only preflight; поддержка x86_64 текущим Fleet, иной target только после отдельной проверки |
| node_id, публичные имена, разрешённые listeners, desired state | Генерировать/валидировать из inventory и утверждённого профиля; не требовать ручной настройки каждой службы |
| DNS API credential и зона; доступ RU188 и контроллерская публичная identity | Однократная защищённая настройка инфраструктуры; private signing key остаётся на RU188 |
| Сервисные TLS/AWG/Ed25519 ключи, конфигурация systemd, CA/SAN, миграции, ACL, leases | Генерировать/проверять автоматически; существующие ключи и клиентские права не пересоздавать |

Текущий формат v1 подтверждён [fi.json](fleet/fi.json) и [fleet_plan.py](fleet_plan.py): schema_version, country_code, node_id, advertise_host, ssh_ipv4, role, services, listeners, status, automatic_bootstrap_allowed, subscriber_publication_allowed, expected_identity_public_sha256. V1 поддерживает combined, фиксированный набор служб/портов и одну запись на страну; будущие роли и несколько нод на страну требуют совместимого v2, не считать их реализованными. Флаг bootstrap не даёт права публикации.

### 8.2 Ошибка → правило кода → обязательная проверка

| Наблюдавшаяся проблема | Сохраняемое решение и регрессионная проверка | Источник |
|---|---|---|
| SSH timeout до SQL (20.11) | До 3 попыток, интервалы 5с только при SSH transport exit 255; прикладную ошибку не ретраить как сетевую | [#423](https://github.com/grunvald91/telegram-proxy-infra/pull/423) |
| Worker не имел необходимых прав, выдача зависала до signed ACK (20.11) | Минимальные SQL grants, проверка owner-scoped trigger и миграции 0139, SECURITY DEFINER с pinned search_path и запретом PUBLIC EXECUTE; FOR SHARE вместо расширения UPDATE. Приёмка по фактически applied peers и подписанным ACK, не по запуску worker | [#412](https://github.com/grunvald91/telegram-proxy-infra/pull/412), [Mnebyvpn #209](https://github.com/grunvald91/Mnebyvpn/pull/209) |
| Гонка отзыва подписки / слабая проверка identity | Транзакционный контроль актуального entitlement, проверка подписанной команды и receipt, безопасные файлы без symlink; отрицательные тесты expiry/replay/identity | [Mnebyvpn #193](https://github.com/grunvald91/Mnebyvpn/pull/193), [#235](https://github.com/grunvald91/telegram-proxy-infra/pull/235) |
| FI пропадал из обновлённой подписки | Разделять свежесть proof для новых выдач и корректное отображение уже подтверждённого доступа; не обходить gates для новых грантов; проверять фактическое обновление существующей ссылки, включая пробный доступ | [#416](https://github.com/grunvald91/telegram-proxy-infra/pull/416), [#418](https://github.com/grunvald91/telegram-proxy-infra/pull/418) |
| Installer/recovery пытался проверять legacy state после изменения | Определять действующий release по pinned manifest, проверять исходники и effective unit, восстанавливать текущий стек без перевыпуска ключей; отдельный режим recovery, а не bootstrap | [#389](https://github.com/grunvald91/telegram-proxy-infra/pull/389), [#546](https://github.com/grunvald91/telegram-proxy-infra/pull/546) |
| Неактивный legacy xray.service при рабочем production VPN | Проверять provisioner, его реальный Xray child, healthz и Nginx upstream, не перезапускать legacy service | [#429](https://github.com/grunvald91/telegram-proxy-infra/pull/429), [#558](https://github.com/grunvald91/telegram-proxy-infra/pull/558) |
| Python helper без executable-bit / неодинаковый CoreDNS reload | Проверять readable root-owned regular file, запуск python3, actual status, конфигурацию и поддерживаемый reload текущей службы | [#560](https://github.com/grunvald91/telegram-proxy-infra/pull/560) |
| Ручной TXT в Jino и неподходящий wildcard *.fi.dns вместо *.fi | DNS API и точный TXT на всех authoritative NS, отдельный ACME home, фактический SAN *.fi.mnebyvpn.site, строгий TLS и проверка current runtime; см. раздел 7 | [#494](https://github.com/grunvald91/telegram-proxy-infra/pull/494), [#522](https://github.com/grunvald91/telegram-proxy-infra/pull/522), [#548](https://github.com/grunvald91/telegram-proxy-infra/pull/548) |
| TLS/DNS локально успешны, но приложение снаружи не работает | Независимо проверить DoT/853, разрешённые и неизвестные credentials, внешнее HTTPS с корректным маршрутом и фактическим выходом; обычные DNS-запросы не списывают premium quota согласно существующей политике | [#531](https://github.com/grunvald91/telegram-proxy-infra/pull/531), [#533](https://github.com/grunvald91/telegram-proxy-infra/pull/533) |
| HTTPS SNI не несёт entitlement | Не обещать, что DNS revoke отключает уже закешированный HTTPS IP; сохранить явно принятую модель shared-IP до отдельного изменения архитектуры | [#531](https://github.com/grunvald91/telegram-proxy-infra/pull/531) |
| Локальный WEB smoke не подтверждает Telegram | Проверять реальный backend, stats, внешний клиент и путь ingress→egress, не выдавать MTProxy вместо WEB | [#553](https://github.com/grunvald91/telegram-proxy-infra/pull/553), [#554](https://github.com/grunvald91/telegram-proxy-infra/pull/554) |
| Пользователь 29.11 сообщил, что FI VPN не работает даже без Smart DNS | Не считать старый handshake доказательством текущего здоровья; отдельно измерять сегменты пользователь→RU188, RU188→FI, FI→интернет и проверять фактическую схему маршрута. Причина потерь между 188 и FI не подтверждена | история проекта 29.11; [#418](https://github.com/grunvald91/telegram-proxy-infra/pull/418) задаёт внешний proof |

### 8.3 Структура кода

Сохранять существующий Python Nodekit и GitHub Actions. Контроллерские Node.js/PostgreSQL модули остаются в Mnebyvpn; общие контракты проверять в обоих репозиториях. Предлагаемые модульные интерфейсы (не реализованные имена файлов): inventory/preflight, host trust, DNS adapter, ACME lifecycle, enrollment, tunnel, VPN, personal DNS, WEB, publication, verify/rollback. Каждый принимает валидированный spec/manifest, возвращает machine-readable результат, проверяет актуальное состояние и допускает безопасный повтор. Запрещены произвольные shell args из событий, повторная установка работающей службы, безусловный restart, silent success при непроверенном live состоянии. Перед любым изменением — offline CI с fixtures и negative tests; отдельно approved main-only live, затем независимый postcheck.

Требование к первому новому серверу: из минимального input контракта в 8.1 получить полный 3-в-1 на чистом VPS, без ручной правки DNS/конфигураций и без воздействия на DE/RU. До выполнения этого теста документ и green CI не равны готовой автоматизации.
