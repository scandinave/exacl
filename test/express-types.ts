/**
 * Compile time checks only: ensures that the public types stay compatible with Express.
 * This file is type checked by `npm test`, its content is never executed.
 */
import express = require('express');
import Authorizer = require('../src/index');

interface User {
  username: string;
  permissions: string[];
}

export function typeChecks(app: express.Express, findUser: (req: express.Request) => Promise<User>): void {
  const middleware: express.RequestHandler = Authorizer.isPermitted('a:view', ['b:view', 'c:view']);
  app.use(middleware);
  app.get('/restricted', Authorizer.isPermitted('restricted:view'), (req, res) => {
    res.send('ok');
  });
  app.get('/manual', async (req, res) => {
    const permitted: boolean = await Authorizer.checkIsPermitted(req, res, 'restricted:view');
    if (!permitted) {
      Authorizer.onDenied(res);
    }
  });

  Authorizer.withPrincipal = () => ({username: 'me', permissions: ['account:view']});
  Authorizer.withPrincipal = (req: express.Request) => findUser(req);
  Authorizer.withPrincipal = async (req: express.Request, res: express.Response) => {
    res.locals.user = await findUser(req);

    return res.locals.user;
  };
  Authorizer.onDenied = (res: express.Response) => {
    res.status(403).json({error: 'Access denied'});
  };

  // @ts-expect-error a principal must have permissions
  Authorizer.withPrincipal = () => ({username: 'me'});
  // @ts-expect-error a permission is a string
  Authorizer.isPermitted(42);
}
