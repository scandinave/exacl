# exacl

A rewrite of exacl with ES6 features and bugfix.
.This module is an express/connect middleware module for enforcing an Apache Shiro inspired authorization system.

## Installation

    $ npm install exacl


## Basic usage
```js
const express = require('express')
const app = express()
const authorization = require("./my_custom_authorization.js");

app.get('/restricted', authorization.isPermitted("restricted:view"), (req, res) => {
  // Restricted content
  ...
})
```

## Documentation

### Definitions

**Permission** - a statement that defines access to an explicit activity, behaviour or action.

**Principal** - usually a website user, assigned permissions to enable access to sets of activities, behaviours, or actions.

### Permission Wildcard Expressions

To practically assign sets of permissions to principals, __exacl__ supports a wildcard enabled permission statement syntax that closely follows the syntax used by [Apache Shiro](http://shiro.apache.org/permissions.html).
A collection of permissions assigned to a principal are compiled by the system into a regular expression.

* Permission statements are composed of from parts delimited by colons ```:```.
* Wildcards match letters, digits, ```-```, ```_``` and ```:```, so they can span several parts: ```*``` matches zero or more characters, ```+``` one or more, and ```?``` zero or one.
* Any other special character, such as ```.```, is matched literally.
* Examples:

| Expression | Description |
| ---------- | ----------- |
| ```'system:*'``` | **String** - has all permissions for system. Works for a single permission statement only |
| ```[ 'system:*', 'activity:create', 'admin:users:roles:get:*' ]``` | **Array** - has all permissions for system and create permissions for activity and can retrieve all roles of all users|

### Initialization

Create a new authorizer in for example a file name authorization.js:
```js
var authorizer = require('exacl');

module.exports = authorizer;
```

### Options
The authorizer can be customized by overriding the following functions. They are shared by the whole application:

- _withPrincipal_ - A Principal, usually a user, is expected to be represented by an object with a permissions property referring to either a single permission or an array of permissions. Defaults to req.user or req.session.user.
- _onDenied_ - Callback function for when permission is denied. Defaults to sending a 403 response.

#### Setting the default principal
withPrincipal must be a function, synchronous or asynchronous, that returns the principal.
```js
// Use a function that returns an object with a "permissions" property
authorizer.withPrincipal = (req, res) => {
  return {
    username    : 'thisismyusername',
    permissions : [ 'account:view', 'payment:view' ]
  }
}
// OR use an asynchronous function
authorizer.withPrincipal = async (req, res) => {
  return await findUser(req)
}
```
If withPrincipal throws or rejects, the ```isPermitted``` middleware passes the error to ```next(err)```.

#### Setting the default onDenied callback
onDenied receives the response object. It must end the request, as the next middleware is not called.
```js
authorizer.onDenied = (res) => {
  res.status(403).send({error: 'Access denied'});
}
```

### TypeScript

Type definitions are included, and compatible with the Express ones.
```ts
import type { Request } from 'express';
import Authorizer from 'exacl'; // Requires esModuleInterop. Otherwise: import Authorizer = require('exacl');

Authorizer.withPrincipal = async (req: Request): Promise<Authorizer.Principal> => {
  return await findUser(req);
};
```

### Express Middleware

__exacl__ uses a fluent API to generate express middleware for enforcing permissions.
```js
const authorization = require("./authorization.js"); // Where the authorizer was configured previously.

app.get('/restricted', authorization.isPermitted("restricted:view"), (req, res) => {
  // Restricted content
  ...
})
```