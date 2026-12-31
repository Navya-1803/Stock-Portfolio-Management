# BE-02 — User Profile and Preferences Service

This is a separate Spring Boot service for BE-02. It follows the Java 21 / Spring Boot 4.2.1 / Maven conventions used by the existing `identity-service`.

## Responsibilities

- Create a profile for the authenticated identity (`POST /api/users/me`).
- Read the authenticated user's profile (`GET /api/users/me`).
- Partially update profile and preferences (`PATCH /api/users/me`).
- Persist profile/preferences in `user_db`, separate from `identity_db`.
- Verify the existing Identity Service JWT using the shared `JWT_SECRET`.

## Important ownership boundary

The Identity Service remains the source of truth for credentials, roles and account lifecycle. This service stores `emailVerified` and `accountStatus` as profile response fields for the agreed BE-02 contract, but they are not client-editable here. A later integration with BE-03 / BE-14 should synchronize authoritative verification and account-status changes. Do not expose these fields as PATCH inputs.

## Database setup

The repository's current MySQL init script does not create `user_db`. Add the following statements to `infrastructure/docker/mysql/init/01-create-databases.sql` for fresh Docker volumes:

```sql
CREATE DATABASE IF NOT EXISTS user_db;
GRANT ALL PRIVILEGES ON user_db.* TO 'stock_user'@'%';
```

For an already-running MySQL container, execute once:

```powershell
docker exec -it stock-portfolio-mysql mysql -uroot -p
```

Then at the MySQL prompt:

```sql
CREATE DATABASE IF NOT EXISTS user_db;
GRANT ALL PRIVILEGES ON user_db.* TO 'stock_user'@'%';
FLUSH PRIVILEGES;
EXIT;
```

Do not delete the MySQL Docker volume. That would remove existing project databases.

## Environment

Set these environment variables before running the service:

- `MYSQL_USER=stock_user`
- `MYSQL_PASSWORD=<the same password used by Docker>`
- `JWT_SECRET=<the exact same secret used by identity-service; at least 32 UTF-8 bytes>`
- Optional: `USER_SERVICE_PORT=8082`
- Optional: `USER_DB_URL=jdbc:mysql://localhost:3307/user_db`

The service intentionally does not contain a real secret in source control.

## Run

From `backend/user-service`:

```powershell
..\identity-service\mvnw.cmd clean test
```

Or use the Maven wrapper included in the Identity Service from the repository root:

```powershell
cd backend/identity-service
.\mvnw.cmd -f ..\user-service\pom.xml clean test
```

Run the service:

```powershell
.\mvnw.cmd -f ..\user-service\pom.xml spring-boot:run
```

## API examples

All endpoints require `Authorization: Bearer <access-token>` from Identity Service.

### Create profile once

`POST http://localhost:8082/api/users/me`

```json
{ "fullName": "Navya Raj" }
```

### Get profile

`GET http://localhost:8082/api/users/me`

### Update profile and preferences

`PATCH http://localhost:8082/api/users/me`

```json
{
  "fullName": "Navya Raj",
  "timezone": "Asia/Kolkata",
  "preferredCurrency": "INR",
  "dateFormat": "dd-MM-yyyy",
  "numberFormat": "INDIAN",
  "theme": "SYSTEM",
  "emailNotifications": true,
  "inAppNotifications": true,
  "pushNotifications": false
}
```

Only fields included in PATCH are updated. `userId`, email, verification state and account status cannot be supplied by the client.

## Tests

Tests use H2 in-memory database and do not require the Docker MySQL container. They cover service behaviour, repository persistence, controller validation, authentication and missing-profile handling.

```powershell
.\mvnw.cmd -f ..\user-service\pom.xml clean test
```

## Notes before merge

- The JWT is verified locally using the same shared HS256 secret as Identity Service.
- Identity Service currently does not put the user's name into the JWT. Therefore the frontend should call POST once after successful registration/login if no profile exists, supplying the name it already has from the registration response.
- The profile is keyed by the Identity Service user ID from the signed JWT. No endpoint accepts a target user ID, which prevents a caller from selecting another user's profile.
- Account-status and email-verification synchronization with BE-03 / BE-14 must be agreed across service owners before claiming cross-service synchronization is complete.
