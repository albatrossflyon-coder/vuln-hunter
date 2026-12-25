pool.query("select * from t where id=$1", [req.params.id]);
