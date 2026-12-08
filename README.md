# mypassport dla Node.js

## Instalacja

Wymaga Node.js 22.12 lub nowszego.

```sh
npm install @besmartandpro/mypassport.network-client
```

## Logowanie

```ts
import {MyPassportClient} from '@besmartandpro/mypassport.network-client';
const passport = await MyPassportClient.discover(new URL(issuer), clientId, clientSecret);
const {url, session} = await passport.begin(redirectUri, ['given_name', 'addresses:read']);
// Zachowaj session na serwerze, powiąż ją z przeglądarką i przekieruj na url.
// W callbacku pobierz i usuń session, również gdy użytkownik anulował.
const {tokens, identity} = await passport.complete(callbackUrl, session);
const profile = await passport.profile(tokens.access_token);
const result = await passport.graphql<{me:{sub:string}}>(tokens.access_token, '{ me { sub } }');
```

Sprawdzaj `result.errors`, także dla HTTP 200. `identity.issuer` i `identity.subject` służą do powiązania lokalnego konta. `refresh` obsługuje wymianę refresh tokenu; rotację zapisuj atomowo pod blokadą.

## Sesje logowania w Redis

Jeśli aplikacja działa na kilku instancjach, użyj wspólnego magazynu sesji dla `LoginFlow`. `put()` zapisuje sesję z TTL, a `take()` odczytuje i usuwa ją w jednej operacji. Połączenie z Redis tworzy aplikacja.

```ts
import {LoginFlow, type AuthorizationSession, type AuthorizationStore} from '@besmartandpro/mypassport.network-client';
const store: AuthorizationStore = {
  async put(state, session, ttl) {
    await redis.set(`mypassport:login:${state}`, JSON.stringify(session), {EX: ttl});
  },
  async take(state) {
    const value = await redis.getDel(`mypassport:login:${state}`);
    return value ? JSON.parse(value) as AuthorizationSession : undefined;
  },
};
const flow = new LoginFlow({client:passport, redirectUri, store, scopes:['given_name', 'addresses:read']});
```

Magazyn musi być dostępny tylko dla backendu. Nie umieszczaj verifiera, sekretu ani tokenów w cookies lub URL. Adaptery zapisują w cookie HttpOnly/SameSite=Lax tylko losowy identyfikator stanu, Secure przy HTTPS. Callback wymaga zgodności cookie/state; stan jest zużywany także po anulowaniu. Pamięć procesu nadaje się wyłącznie do testów.

Integracje: `@besmartandpro/mypassport.network-express`, `@besmartandpro/mypassport.network-next`. Komponenty przeglądarkowe znajdziesz w `@besmartandpro/mypassport.network-react` i `@besmartandpro/mypassport.network-vue`.

## Język logowania

`client.begin(redirectUri, scopes, "en")` przekazuje wskazówkę języka do OAuth; `LoginFlow` przyjmuje opcję `language`. Wskazówka OAuth nie nadpisuje wyboru zapisanego przez użytkownika.

## Edytor adresu

`addresses:write` pozwala otworzyć edytor mypassport przez `POST /api/widget-sessions`. Nie umożliwia bezpośredniego zapisu adresu przez REST ani GraphQL. Użytkownik zapisuje zmiany w oknie mypassport; odczyt wyniku wymaga osobnego `addresses:read`.
