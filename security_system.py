import sqlite3
from datetime import datetime, timedelta


class SecurityDB:
    def __init__(self, db_name="security.db"):
        self.conn = sqlite3.connect(db_name)
        self.cursor = self.conn.cursor()
        self.create_tables()

    def create_tables(self):
        self.cursor.execute('''
                            CREATE TABLE IF NOT EXISTS EventSources
                            (
                                id
                                INTEGER
                                PRIMARY
                                KEY
                                AUTOINCREMENT,
                                name
                                TEXT
                                UNIQUE,
                                location
                                TEXT,
                                type
                                TEXT
                            )
                            ''')
        self.cursor.execute('''
                            CREATE TABLE IF NOT EXISTS EventTypes
                            (
                                id
                                INTEGER
                                PRIMARY
                                KEY
                                AUTOINCREMENT,
                                type_name
                                TEXT
                                UNIQUE,
                                severity
                                TEXT
                            )
                            ''')
        self.cursor.execute('''
                            CREATE TABLE IF NOT EXISTS SecurityEvents
                            (
                                id
                                INTEGER
                                PRIMARY
                                KEY
                                AUTOINCREMENT,
                                timestamp
                                DATETIME,
                                source_id
                                INTEGER,
                                event_type_id
                                INTEGER,
                                message
                                TEXT,
                                ip_address
                                TEXT,
                                username
                                TEXT,
                                FOREIGN
                                KEY
                            (
                                source_id
                            ) REFERENCES EventSources
                            (
                                id
                            ),
                                FOREIGN KEY
                            (
                                event_type_id
                            ) REFERENCES EventTypes
                            (
                                id
                            )
                                )
                            ''')
        self.conn.commit()

    def add_source(self, name, location, type):
        try:
            self.cursor.execute("INSERT INTO EventSources (name, location, type) VALUES (?, ?, ?)",
                                (name, location, type))
            self.conn.commit()
            return self.cursor.lastrowid
        except sqlite3.IntegrityError:
            self.cursor.execute("SELECT id FROM EventSources WHERE name = ?", (name,))
            return self.cursor.fetchone()[0]

    def add_event_type(self, type_name, severity):
        try:
            self.cursor.execute("INSERT INTO EventTypes (type_name, severity) VALUES (?, ?)", (type_name, severity))
            self.conn.commit()
            return self.cursor.lastrowid
        except sqlite3.IntegrityError:
            self.cursor.execute("SELECT id FROM EventTypes WHERE type_name = ?", (type_name,))
            return self.cursor.fetchone()[0]

    def add_event(self, source_id, event_type_id, message, ip_address=None, username=None):
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.cursor.execute('''
                            INSERT INTO SecurityEvents (timestamp, source_id, event_type_id, message, ip_address, username)
                            VALUES (?, ?, ?, ?, ?, ?)
                            ''', (timestamp, source_id, event_type_id, message, ip_address, username))
        self.conn.commit()

    def get_login_failed_24h(self):
        yesterday = (datetime.now() - timedelta(days=1)).strftime("%Y-%m-%d %H:%M:%S")
        self.cursor.execute('''
                            SELECT *
                            FROM SecurityEvents
                                     JOIN EventTypes ON SecurityEvents.event_type_id = EventTypes.id
                            WHERE EventTypes.type_name = 'Login Failed'
                              AND SecurityEvents.timestamp >= ?
                            ''', (yesterday,))
        return self.cursor.fetchall()

    def get_suspicious_ips(self):
        yesterday = (datetime.now() - timedelta(days=1)).strftime("%Y-%m-%d %H:%M:%S")
        self.cursor.execute('''
                            SELECT ip_address, COUNT(*) as attempts
                            FROM SecurityEvents
                                     JOIN EventTypes ON SecurityEvents.event_type_id = EventTypes.id
                            WHERE EventTypes.type_name = 'Login Failed'
                              AND SecurityEvents.timestamp >= ?
                            GROUP BY ip_address
                            HAVING attempts > 5
                            ''', (yesterday,))
        return self.cursor.fetchall()

    def get_critical_events_week(self):
        week_ago = (datetime.now() - timedelta(days=7)).strftime("%Y-%m-%d %H:%M:%S")
        self.cursor.execute('''
                            SELECT EventSources.name, COUNT(*) as count
                            FROM SecurityEvents
                                JOIN EventTypes
                            ON SecurityEvents.event_type_id = EventTypes.id
                                JOIN EventSources ON SecurityEvents.source_id = EventSources.id
                            WHERE EventTypes.severity = 'Critical' AND SecurityEvents.timestamp >= ?
                            GROUP BY EventSources.name
                            ''', (week_ago,))
        return self.cursor.fetchall()

    def search_in_message(self, keyword):
        self.cursor.execute("SELECT * FROM SecurityEvents WHERE message LIKE ?", ('%' + keyword + '%',))
        return self.cursor.fetchall()


def main():
    db = SecurityDB()

    # Якщо база порожня, наповнюємо її тестовими даними
    db.cursor.execute("SELECT COUNT(*) FROM EventTypes")
    if db.cursor.fetchone()[0] == 0:
        print("База порожня. Заповнюємо тестовими даними...")
        db.add_event_type("Login Success", "Informational")
        db.add_event_type("Login Failed", "Warning")
        db.add_event_type("Port Scan Detected", "Warning")
        db.add_event_type("Malware Alert", "Critical")

        s1 = db.add_source("Firewall_A", "192.168.1.1", "Firewall")
        s2 = db.add_source("Web_Server_Logs", "10.0.0.5", "Web Server")
        s3 = db.add_source("IDS_Sensor_B", "192.168.1.100", "IDS")

        db.add_event(s1, 1, "User admin logged in successfully", "192.168.1.50", "admin")
        db.add_event(s2, 2, "Failed login attempt for user root", "10.0.0.20", "root")
        db.add_event(s2, 2, "Failed login attempt for user admin", "10.0.0.20", "admin")
        db.add_event(s2, 2, "Failed login attempt for user test", "10.0.0.20", "test")
        db.add_event(s2, 2, "Failed login attempt for user guest", "10.0.0.20", "guest")
        db.add_event(s2, 2, "Failed login attempt for user oracle", "10.0.0.20", "oracle")
        db.add_event(s2, 2, "Failed login attempt for user sa", "10.0.0.20", "sa")
        db.add_event(s3, 3, "Port scan detected from external IP", "8.8.8.8")
        db.add_event(s3, 4, "Malware signature detected!", "8.8.8.8")
        db.add_event(s1, 4, "Critical malware found in traffic", "10.0.0.30")
        db.add_event(s1, 1, "User john logged in", "192.168.1.60", "john")
        print("Тестові дані додано.\n")

    # Меню для користувача
    while True:
        print("\n--- МЕНЮ СИСТЕМИ ЛОГУВАННЯ ПОДІЙ ---")
        print("1. Показати всі події 'Login Failed' за останні 24 години")
        print("2. Виявити підозрілі IP (більше 5 невдалих спроб за годину)")
        print("3. Показати критичні події за останній тиждень (згруповані)")
        print("4. Знайти події за ключовим словом у повідомленні")
        print("5. Додати нову подію")
        print("0. Вихід")

        choice = input("Оберіть дію: ")

        if choice == '1':
            events = db.get_login_failed_24h()
            print(f"\nЗнайдено {len(events)} подій:")
            for e in events:
                print(e)

        elif choice == '2':
            suspicious = db.get_suspicious_ips()
            if suspicious:
                print("\nПідозрілі IP (потенційна атака):")
                for ip, count in suspicious:
                    print(f"IP: {ip} | Спроби: {count}")
            else:
                print("\nПідозрілих IP не виявлено.")

        elif choice == '3':
            critical = db.get_critical_events_week()
            if critical:
                print("\nКритичні події за тиждень по джерелах:")
                for source, count in critical:
                    print(f"Джерело: {source} | Кількість: {count}")
            else:
                print("\nКритичних подій не знайдено.")

        elif choice == '4':
            keyword = input("Введіть ключове слово для пошуку: ")
            results = db.search_in_message(keyword)
            print(f"\nЗнайдено {len(results)} подій зі словом '{keyword}':")
            for r in results:
                print(r)

        elif choice == '5':
            print("\nСтворення нової події:")
            # Для простоти беремо перше джерело та тип, які є в базі
            db.cursor.execute("SELECT id, name FROM EventSources")
            sources = db.cursor.fetchall()
            print("Доступні джерела:", [s[1] for s in sources])
            src_id = int(input("Введіть ID джерела: "))

            db.cursor.execute("SELECT id, type_name FROM EventTypes")
            types = db.cursor.fetchall()
            print("Доступні типи подій:", [t[1] for t in types])
            type_id = int(input("Введіть ID типу події: "))

            msg = input("Введіть текст повідомлення: ")
            ip = input("Введіть IP-адресу (або Enter, щоб пропустити): ")
            user = input("Введіть ім'я користувача (або Enter, щоб пропустити): ")

            db.add_event(src_id, type_id, msg, ip if ip else None, user if user else None)
            print("Подію успішно додано!")

        elif choice == '0':
            print("Вихід з програми...")
            break
        else:
            print("Невірний вибір. Спробуйте ще раз.")


if __name__ == "__main__":
    main()
