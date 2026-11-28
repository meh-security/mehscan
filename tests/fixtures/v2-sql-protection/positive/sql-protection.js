function review(models, query, email) {
  return models.sequelize.query(query, { type: "select", bind: [email] });
}
